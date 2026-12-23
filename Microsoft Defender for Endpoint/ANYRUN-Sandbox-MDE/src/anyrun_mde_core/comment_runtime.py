import hashlib
import json
import logging
import os
import time

from .api_errors import RequestBudgetExceeded, RequestDeferred
from .comment_commands import parse_time
from .comment_discovery import Discovery
from .comment_engine import CommentEngine
from .comment_store import BlobControl
from .defender import MicrosoftDefender
from .timestamps import stamp, utc_now
from .utils import sanitize_error_text
from .workflow_bridge import WorkflowOutbox


def _integer(name, default, low, high):
    value = int(os.environ.get(name, str(default)))
    if not low <= value <= high:
        raise ValueError(f'{name} must be between {low} and {high}.')
    return value


def run_once():
    authors = [
        value.strip()
        for value in os.environ.get('ANYRUN_COMMENT_ALLOWED_AUTHORS', '').split(',')
        if value.strip()
    ]
    start = os.environ.get('ANYRUN_COMMENT_START_AT', '')
    if not authors or not start:
        raise ValueError('Set ANYRUN_COMMENT_ALLOWED_AUTHORS and ANYRUN_COMMENT_START_AT.')
    parse_time(start)
    page_size = _integer('ANYRUN_COMMENT_PAGE_SIZE', 500, 1, 1000)
    budget = _integer('ANYRUN_COMMENT_REQUEST_BUDGET', 20, 4, 60)
    since = os.environ.get('ANYRUN_COMMENT_DISCOVERY_SINCE', '').strip() or None
    if since:
        since = stamp(parse_time(since))
    client = MicrosoftDefender(
        logging,
        request_budget=budget,
        deadline_monotonic=time.monotonic()
        + _integer('ANYRUN_COMMENT_POLL_BUDGET_SECONDS', 45, 5, 240),
    )
    connection = os.environ.get('AzureStorageConnectionString', '')
    if not connection or not os.environ.get('AzureWebJobsStorage', ''):
        raise ValueError('Set AzureStorageConnectionString and AzureWebJobsStorage.')
    store = BlobControl(connection)
    with store.guard():
        queue = WorkflowOutbox(connection)
        engine = CommentEngine(client, store, queue, authors=authors, start_at=start)
        cursor_key = (
            'incremental-v4-'
            + hashlib.sha256(json.dumps([client.tenant, 'mde', since]).encode()).hexdigest()
        )
        discovery = Discovery(
            client,
            store,
            cursor_key,
            start_at=start,
            authors=authors,
            now=utc_now,
            page_size=page_size,
            pages_per_poll=_integer('ANYRUN_COMMENT_PAGES_PER_POLL', 5, 1, 20),
            overlap_seconds=_integer('ANYRUN_COMMENT_OVERLAP_SECONDS', 600, 60, 86400),
            reconcile_seconds=_integer('ANYRUN_COMMENT_RECONCILE_SECONDS', 1800, 60, 86400),
            since=since,
            pending_limit=_integer('ANYRUN_COMMENT_PENDING_LIMIT', 10000, 500, 100000),
        )
        processed, failed = _process_due(discovery, engine)
        return {
            'processed_alerts': processed,
            'failed_alerts': failed,
            'request_count': client.request_count,
            'checked_at': utc_now(),
            'pending_jobs': queue.pending(store),
            **discovery.report(),
        }


def _process_due(discovery, engine):
    processed = failed = 0
    try:
        if not discovery.cooling_down() and discovery.scan():
            for alert_id in discovery.due():
                try:
                    engine.run_alert(alert_id)
                except (RequestBudgetExceeded, RequestDeferred):
                    raise
                except Exception as error:
                    logging.warning(
                        'Comment processing failed for %s: %s',
                        alert_id,
                        sanitize_error_text(error),
                    )
                    failed += 1
                    discovery.failed(alert_id)
                else:
                    # A failed control-state save must abort the tick,
                    # not be misclassified as an alert/API failure.
                    discovery.complete(alert_id)
                    processed += 1
    except RequestBudgetExceeded:
        pass  # Captured IDs and page positions remain durable for the next tick.
    except RequestDeferred as error:
        discovery.defer(error.retry_at)
    return processed, failed
