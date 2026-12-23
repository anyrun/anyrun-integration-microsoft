import json
import logging
import math
import threading
import time
import traceback
from datetime import UTC, datetime

import azure.functions as func

from anyrun_mde_core.api_errors import SandboxAPIError, SubmissionRejected
from anyrun_mde_core.config import Config
from anyrun_mde_core.defender import MicrosoftDefender
from anyrun_mde_core.job_status import JobStatusStore
from anyrun_mde_core.processor import RecoveryRequired, process_alert
from anyrun_mde_core.sandbox_client import BoundedBaseConnector
from anyrun_mde_core.selection import SelectionRejected, validate_selection
from anyrun_mde_core.timestamps import utc_now
from anyrun_mde_core.utils import get_anyrun_base_domain, get_env_variable, sanitize_error_text

LEASE_RENEWAL_DEADLINE_SECONDS = 50
STATUS_WRITE_ATTEMPTS = 3
TERMINAL_STATUS_WRITE_ATTEMPTS = 5
STATUS_WRITE_BUDGET_SECONDS = 10
TERMINAL_STATUS_WRITE_BUDGET_SECONDS = 30


def main(job: func.QueueMessage) -> None:
    payload = json.loads(job.get_body().decode('utf-8'))
    store = JobStatusStore.from_environment()
    # A renewed, expiring lease prevents overlapping queue deliveries for one
    # job. Do not mutate status if another worker already owns the job.
    with store.claim(payload['job_id']) as lease:
        stop = threading.Event()
        lease_lost = threading.Event()

        thread = threading.Thread(
            target=_keep_alive,
            args=(store, payload['job_id'], lease, stop, lease_lost),
            name='anyrun-job-heartbeat',
            daemon=True,
        )
        thread.start()
        try:
            _run_job(payload, max(1, int(job.dequeue_count or 1)), store, lease_lost)
        finally:
            stop.set()
            thread.join(timeout=10)


def _keep_alive(store, job_id, lease, stop, lease_lost):
    """Independent of long Live Response calls and bounded Sandbox requests."""
    last_heartbeat = time.monotonic()
    last_renewed = last_heartbeat
    while not stop.wait(20):
        if time.monotonic() - last_renewed >= LEASE_RENEWAL_DEADLINE_SECONDS:
            # Ten-second safety margin for network/clock scheduling. Do not
            # assume ownership across an expired lease or try to regain it.
            lease_lost.set()
            logging.error('ANY.RUN job %s worker lease renewal deadline expired.', job_id)
            return
        try:
            lease.renew()
        except Exception as error:
            code = getattr(error, 'error_code', None)
            code = getattr(code, 'value', code)
            if (
                code
                in {
                    'LeaseIdMismatchWithLeaseOperation',
                    'LeaseLost',
                    'LeaseNotPresentWithLeaseOperation',
                }
                or time.monotonic() - last_renewed >= LEASE_RENEWAL_DEADLINE_SECONDS
            ):
                lease_lost.set()
                logging.error('ANY.RUN job %s lost its worker lease.', job_id)
                return
            logging.warning(
                'Lease renewal temporarily failed for job %s: %s.', job_id, type(error).__name__
            )
            continue
        last_renewed = time.monotonic()
        if time.monotonic() - last_heartbeat >= Config.HEARTBEAT_SECONDS:
            try:
                store.touch(job_id)
            except Exception as error:
                logging.warning(
                    'Heartbeat write failed for job %s: %s', job_id, type(error).__name__
                )
            last_heartbeat = time.monotonic()


def _run_job(
    payload: dict, attempt: int, status_store: JobStatusStore, lease_lost: threading.Event
) -> None:
    """Run the long-lived Defender and ANY.RUN workflow outside the HTTP call."""
    if payload.get('manual_request_id') and not payload.get('selected_evidence'):
        raise ValueError('A manual job requires an explicit evidence selection.')
    job_id = payload['job_id']
    alert_id = payload['alert_id']

    logging.info(
        'Starting ANY.RUN job %s for alert %s (dequeue count %s).',
        job_id,
        alert_id,
        attempt,
    )

    resume_state = _load_active_job(status_store, job_id, alert_id, lease_lost)
    if resume_state is None:
        return
    try:
        analyses = _execute_job(payload, attempt, status_store, lease_lost, resume_state)
    except Exception as error:
        if lease_lost.is_set():
            raise  # Another delivery may own this job; do not overwrite it.
        _record_failure(payload, attempt, status_store, lease_lost, error)
        if isinstance(error, SelectionRejected):
            return
        raise
    except BaseException as error:
        if lease_lost.is_set():
            raise
        _persist_status(
            status_store,
            job_id,
            state='failed' if attempt >= Config.QUEUE_MAX_DEQUEUE_COUNT else 'retrying',
            stage='interrupted',
            attempt=attempt,
            error_type=type(error).__name__,
            error='Worker interrupted; the next queue delivery will resume saved tasks.',
            attempts=TERMINAL_STATUS_WRITE_ATTEMPTS,
            budget_seconds=TERMINAL_STATUS_WRITE_BUDGET_SECONDS,
        )
        raise

    if lease_lost.is_set():
        raise RuntimeError('Worker lease was lost before completion tracking.')
    _complete_job(payload, status_store, attempt, analyses)


def _load_active_job(status_store, job_id, alert_id, lease_lost):
    resume_state = status_store.get(job_id)
    if not isinstance(resume_state, dict):
        raise RuntimeError('Job checkpoint is missing; refusing unsafe submission.')
    if resume_state.get('state') == 'completed':
        return None
    if resume_state.get('stage') == 'selection_rejected':
        _finish_rejection(status_store, alert_id, job_id, resume_state, lease_lost)
        return None
    if resume_state.get('state') == 'failed':
        raise RuntimeError('Job already failed; inspect its checkpoint before recovery.')
    return resume_state


def _execute_job(payload, attempt, status_store, lease_lost, resume_state):
    job_id = payload['job_id']
    started_at = resume_state.get('work_started_at') or utc_now()
    elapsed = (datetime.now(UTC) - datetime.fromisoformat(started_at)).total_seconds()
    deadline_monotonic = time.monotonic() + max(0, Config.JOB_TIME_BUDGET_SECONDS - elapsed)
    checkpoints = list(resume_state.get('analyses') or [])
    _persist_status(
        status_store,
        job_id,
        state='processing',
        stage='resumed' if attempt > 1 else 'worker_started',
        attempt=attempt,
        work_started_at=started_at,
        error=None,
        error_type=None,
    )

    if _all_enriched(checkpoints, resume_state):
        # Recovery only needs the final status write, even if Sandbox is down.
        return checkpoints
    selected = payload.get('selected_evidence')
    if selected is not None:
        selected = validate_selection(selected, payload['machine_os_platform'])
    _authorize_sandbox(deadline_monotonic)

    def update_progress(state: str, details: dict) -> None:
        if lease_lost.is_set():
            raise RuntimeError('Worker lease was lost; stopping this delivery.')
        # Progress telemetry must never abort a paid analysis. Terminal
        # states and checkpoints retain retries. Only _keep_alive writes
        # periodic heartbeats; optional progress is attempted once.
        _persist_status(
            status_store,
            job_id,
            state=state,
            stage=state,
            attempts=1,
            **details,
        )

    def save_checkpoint(state: str, item: dict) -> None:
        if lease_lost.is_set():
            raise RuntimeError('Worker lease was lost; refusing further side effects.')
        _update_checkpoints(checkpoints, item)
        if not _persist_status(
            status_store,
            job_id,
            state=state,
            stage=state,
            analyses=checkpoints,
            latest_analysis=item,
            work_started_at=started_at,
            attempt=attempt,
        ):
            raise RuntimeError(
                'Durable analysis checkpoint could not be saved; automatic submission is stopped.'
            )

    analyses = process_alert(
        job_id=job_id,
        alert_id=payload['alert_id'],
        alert_source=payload['alert_source'],
        machine_os_platform=payload['machine_os_platform'],
        analysis_options=payload['analysis_options'],
        deadline_monotonic=deadline_monotonic,
        status_callback=update_progress,
        checkpoint_callback=save_checkpoint,
        resume_state=resume_state,
        selected_evidence=selected,
    )
    if not analyses:
        raise RuntimeError('No alert evidence could be submitted to ANY.RUN.')
    return analyses


def _all_enriched(checkpoints, state):
    return (
        bool(checkpoints)
        and len(checkpoints) >= state.get('evidence_count', math.inf)
        and all(item.get('enriched') for item in checkpoints)
    )


def _update_checkpoints(checkpoints, item):
    identity = item.get('evidence_key') or item.get('task_uuid')
    for index, saved in enumerate(checkpoints):
        if (saved.get('evidence_key') or saved.get('task_uuid')) == identity:
            checkpoints[index] = item
            break
    else:
        checkpoints.append(item)


def _authorize_sandbox(deadline_monotonic):
    with BoundedBaseConnector(
        api_key=get_env_variable('ANYRUN_API_KEY'),
        integration=Config.VERSION,
        root_url=get_anyrun_base_domain(),
        deadline_monotonic=deadline_monotonic,
    ) as connector:
        connector.check_authorization()


def _record_failure(payload, attempt, status_store, lease_lost, error):
    job_id = payload['job_id']
    alert_id = payload['alert_id']
    error_text = sanitize_error_text(error)
    logging.error(
        'ANY.RUN job %s failed for alert %s with %s: %s\nTraceback frames:\n%s',
        job_id,
        alert_id,
        type(error).__name__,
        error_text,
        ''.join(traceback.format_list(traceback.extract_tb(error.__traceback__))),
    )
    if isinstance(error, SelectionRejected):
        if not _persist_status(
            status_store,
            job_id,
            state='failed',
            stage='selection_rejected',
            attempt=attempt,
            error=error_text,
            error_type=type(error).__name__,
        ):
            raise RuntimeError('Could not persist the selection rejection.') from error
        _finish_rejection(status_store, alert_id, job_id, {'error': error_text}, lease_lost)
        return
    terminal = (
        isinstance(error, (RecoveryRequired, SubmissionRejected))
        or (isinstance(error, SandboxAPIError) and error.status_code in {400, 401, 403, 413, 422})
        or attempt >= Config.QUEUE_MAX_DEQUEUE_COUNT
    )
    _persist_status(
        status_store,
        job_id,
        state='failed' if terminal else 'retrying',
        stage='failed' if terminal else 'retry_pending',
        attempt=attempt,
        error=error_text,
        error_type=type(error).__name__,
        attempts=TERMINAL_STATUS_WRITE_ATTEMPTS,
        budget_seconds=TERMINAL_STATUS_WRITE_BUDGET_SECONDS,
    )
    if terminal:
        _add_failure_comment(alert_id, job_id, error, manual=bool(payload.get('manual_request_id')))


def _complete_job(payload, status_store, attempt, analyses):
    job_id = payload['job_id']
    alert_id = payload['alert_id']
    completed_persisted = _persist_status(
        status_store,
        job_id,
        state='completed',
        stage='completed',
        attempt=attempt,
        analysis_count=len(analyses),
        analyses=analyses,
        error=None,
        error_type=None,
        attempts=TERMINAL_STATUS_WRITE_ATTEMPTS,
        budget_seconds=TERMINAL_STATUS_WRITE_BUDGET_SECONDS,
    )
    if not completed_persisted:
        logging.error(
            'ANY.RUN job %s completed, but its terminal status could not be persisted.',
            job_id,
        )
        _add_tracking_failure_comment(
            alert_id, job_id, manual=bool(payload.get('manual_request_id'))
        )
        # All business checkpoints are durable now, so a queue retry can safely
        # persist completed without creating another paid analysis.
        raise RuntimeError(
            'Completed job could not persist its terminal status; safe recovery will retry.'
        )
    logging.info('Completed ANY.RUN job %s for alert %s.', job_id, alert_id)


def _finish_rejection(store, alert_id, job_id, status, lease_lost):
    if status.get('notification') in {'posted', 'alert_missing'}:
        return
    if lease_lost.is_set():
        raise RuntimeError('Worker lease lost before rejection notification.')
    from anyrun_mde_core.manual_comments import post_once

    posted = post_once(
        MicrosoftDefender(logging),
        alert_id,
        'ANY.RUN: ' + status['error'],
        f'{job_id}:rejected',
        allow_missing=True,
    )
    if lease_lost.is_set() or not _persist_status(
        store,
        job_id,
        state='failed',
        stage='selection_rejected',
        notification='posted' if posted is not None else 'alert_missing',
    ):
        raise RuntimeError('Could not confirm rejection notification.')


def _persist_status(
    status_store: JobStatusStore,
    job_id: str,
    *,
    attempts: int = STATUS_WRITE_ATTEMPTS,
    budget_seconds: int = STATUS_WRITE_BUDGET_SECONDS,
    **status: object,
) -> bool:
    """Persist observability data with bounded retries and no business abort."""
    deadline = time.monotonic() + budget_seconds
    for current_attempt in range(1, attempts + 1):
        if current_attempt > 1 and time.monotonic() >= deadline:
            break
        try:
            status_store.update(job_id, **status)
            return True
        except Exception as error:
            logging.warning(
                'Could not persist ANY.RUN job %s status %s (%s/%s): %s: %s',
                job_id,
                status.get('state', 'unknown'),
                current_attempt,
                attempts,
                type(error).__name__,
                sanitize_error_text(error),
            )
            if current_attempt < attempts:
                remaining = deadline - time.monotonic()
                delay = min(2 ** (current_attempt - 1), 4, max(0, remaining))
                if delay <= 0:
                    break
                time.sleep(delay)
    return False


def _add_failure_comment(
    alert_id: str, job_id: str, error: Exception, *, manual: bool = False
) -> None:
    error_text = sanitize_error_text(error)
    if manual:
        comment = (
            f'ANY.RUN: Analysis failed ({type(error).__name__}).'
            f'\n{error_text[:350] or "See Function App logs."}'
        )
    else:
        comment = (
            f'ANY.RUN analysis failed. Job ID: {job_id}. '
            f'Error: {type(error).__name__}: {error_text or "unspecified error"}. '
            'See Function App logs for details.'
        )
    _post_job_warning(alert_id, job_id, comment, 'failed' if manual else None)


def _add_tracking_failure_comment(alert_id: str, job_id: str, *, manual: bool = False) -> None:
    if manual:
        comment = (
            'ANY.RUN: Analysis complete; tracking update delayed. See the result in this alert.'
        )
    else:
        comment = (
            f'ANY.RUN analysis completed for job {job_id}, but its final tracking '
            'status could not be saved. The analysis result and indicators were '
            'already added to this alert. See Function App logs for details.'
        )
    _post_job_warning(alert_id, job_id, comment, 'tracking-warning' if manual else None)


def _post_job_warning(alert_id: str, job_id: str, comment: str, marker: str | None) -> None:
    """A failed notification must preserve the original worker exception."""
    try:
        client = MicrosoftDefender(logging)
        if marker:
            from anyrun_mde_core.manual_comments import post_once

            post_once(client, alert_id, comment, f'{job_id}:{marker}')
        else:
            client.add_comment(alert_id, comment)
    except Exception as error:
        logging.error(
            'Could not post a warning for ANY.RUN job %s and alert %s: %s: %s',
            job_id,
            alert_id,
            type(error).__name__,
            sanitize_error_text(error),
        )
