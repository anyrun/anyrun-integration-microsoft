"""Persist selections and freeze the job payload before publishing to the queue."""

import contextlib
import copy
import hashlib
import json
import logging
import os
import time
from datetime import UTC, datetime, timedelta
from uuid import UUID

from azure.core.exceptions import ResourceExistsError, ResourceNotFoundError
from azure.storage.blob import BlobServiceClient, ContentSettings

from .analysis_profile import validate_profiles
from .api_errors import MDEError
from .blob_lease import blob_lease
from .comment_commands import parse_time
from .comment_discovery import active_alert
from .comment_store import MAX_QUEUE_BYTES, ManualQueue
from .defender import MicrosoftDefender
from .manual_comments import post_once
from .selection import SelectionRejected, alert_objects, identity, validate_selection
from .timestamps import utc_now

CONTAINER = 'anyrun-comment-requests'


MAX_WORKFLOW_FIELD_LENGTH = 2048
REDISPATCH_WINDOW = timedelta(hours=24)


def job_key(value):
    if not isinstance(value, str) or str(UUID(value)) != value:
        raise ValueError('job_id must be a canonical UUID.')
    return value


class WorkflowOutbox:
    def __init__(self, connection):
        self.container = BlobServiceClient.from_connection_string(
            connection, retry_total=0, connection_timeout=5, read_timeout=10
        ).get_container_client(CONTAINER)
        with contextlib.suppress(ResourceExistsError):
            self.container.create_container()

    def _blob(self, job_id):
        return self.container.get_blob_client('requests/' + job_key(job_id) + '.json')

    def load(self, job_id):
        try:
            return json.loads(self._blob(job_id).download_blob().readall())
        except ResourceNotFoundError:
            return None

    def save(self, value, *, overwrite=True):
        self._blob(value['job_id']).upload_blob(
            json.dumps(value).encode(),
            overwrite=overwrite,
            content_settings=ContentSettings(content_type='application/json'),
        )

    def enqueue(self, payload):
        payload = copy.deepcopy(payload)
        job_id = job_key(payload['job_id'])
        payload['selected_evidence'] = validate_selection(
            payload.get('selected_evidence'), payload['machine_os_platform']
        )
        if not payload.get('manual_request_id'):
            raise ValueError('Only an explicit saved comment selection can enter this outbox.')
        digest = hashlib.sha256(identity(payload).encode()).hexdigest()
        try:
            self.save(
                {'job_id': job_id, 'state': 'pending', 'fingerprint': digest, 'payload': payload},
                overwrite=False,
            )
        except ResourceExistsError as error:
            current = self.load(job_id)
            if not current or current['fingerprint'] != digest:
                raise ValueError(
                    'Conflicting saved payload for this command; dispatch stopped.'
                ) from error
        # Marker follows the canonical write. If this fails the engine retries
        # enqueue with the same command/job ID before acknowledging dispatch.
        with contextlib.suppress(ResourceExistsError):
            self.container.get_blob_client('pending/' + job_id).upload_blob(b'', overwrite=False)

    def pending(self, store):
        # Page rotation also gives later jobs a turn when a workflow cannot dispatch.
        position = store.load('outbox-page') or {}
        pages = self.container.list_blobs(
            name_starts_with='pending/', include=['metadata'], results_per_page=10
        ).by_page(position.get('token'))
        result = []
        now = int(time.time())
        for item in next(pages, ()):
            marker = self.container.get_blob_client(item.name)
            job_id = item.name.removeprefix('pending/')
            try:
                if int((item.metadata or {}).get('retry_at', 0)) > now:
                    continue
                value = self.load(job_id)
                if not isinstance(value, dict) or value.get('job_id') != job_id:
                    raise ValueError('Missing or inconsistent saved request.')
                state = value.get('state')
                if state == 'dispatched' or (
                    state == 'rejected' and value.get('notification') in {'posted', 'alert_missing'}
                ):
                    self.clear_pending(job_id)
                    continue
                if state not in {'pending', 'rejected'}:
                    raise ValueError('Invalid request state.')
                if state == 'pending':
                    validate_selection(value['payload']['selected_evidence'])
                # A lost poll response will re-offer this job after the delay.
                marker.set_blob_metadata({'retry_at': str(now + 60)})
                result.append({'job_id': job_id})
            except ResourceNotFoundError:
                continue  # Concurrent dispatch already claimed and removed the marker.
            except (ValueError, KeyError, TypeError):
                logging.error(
                    'Invalid saved comment request at %s. Inspect its request and marker blobs.',
                    item.name,
                )
                with contextlib.suppress(ResourceNotFoundError):
                    marker.set_blob_metadata({'retry_at': str(now + 900)})
        if position.get('token') != pages.continuation_token:
            store.save('outbox-page', {'token': pages.continuation_token})
        return result

    def clear_pending(self, job_id):
        with contextlib.suppress(ResourceNotFoundError):
            self.container.get_blob_client('pending/' + job_key(job_id)).delete_blob()

    def claim(self, job_id):
        return blob_lease(self.container.get_blob_client('locks/' + job_key(job_id)))


def dispatch(job_id, profiles, workflow_run, *, outbox=None, client=None, queue=None):
    """Accept a saved request ID, never arbitrary evidence from the HTTP body."""
    job_key(job_id)
    if not isinstance(workflow_run, dict) or not all(
        isinstance(workflow_run.get(k), str)
        and 0 < len(workflow_run[k]) <= MAX_WORKFLOW_FIELD_LENGTH
        for k in ('workflow_id', 'run_name')
    ):
        raise ValueError('Logic App workflow_id and run_name are required.')
    outbox = outbox or WorkflowOutbox(os.environ['AzureStorageConnectionString'])
    with outbox.claim(job_id) as lease:
        value = outbox.load(job_id)
        if not value:
            raise ValueError('Unknown saved comment request; nothing was submitted.')
        state = value['state']
        if state == 'dispatched' or (
            state == 'rejected' and value.get('notification') in {'posted', 'alert_missing'}
        ):
            outbox.clear_pending(job_id)
            return {'job_id': job_id, 'dispatch_state': state}
        if state == 'rejected':
            return _finish_rejection(value, outbox, lease, client)
        if state != 'pending':
            raise RuntimeError('Invalid saved request state.')

        payload = value['payload']
        try:
            payload['selected_evidence'] = validate_selection(
                payload.get('selected_evidence'), payload['machine_os_platform']
            )
        except SelectionRejected as error:
            return _reject(value, outbox, lease, client, str(error))

        if 'dispatch_prepared_at' in value:
            prepared = value.get('dispatch_prepared_at')
            if not prepared or datetime.now(UTC) - parse_time(prepared) > REDISPATCH_WINDOW:
                return _reject(
                    value,
                    outbox,
                    lease,
                    client,
                    'Automatic redispatch stopped after 24 hours. '
                    'Inspect saved job/task checkpoints before recovery.',
                )
        else:
            rejection = _prepare_dispatch(
                value, profiles, workflow_run, outbox, lease, client=client
            )
            if rejection is not None:
                return rejection

        queue = queue or ManualQueue(os.environ['AzureWebJobsStorage'])
        lease.renew()
        queue.enqueue(value['payload'])
        receipt = {
            'job_id': job_id,
            'fingerprint': value['fingerprint'],
            'state': 'dispatched',
            'workflow_run': value['workflow_run'],
        }
        lease.renew()
        outbox.save(receipt)
        outbox.clear_pending(job_id)
        return {'job_id': job_id, 'dispatch_state': 'dispatched'}


def _prepare_dispatch(value, profiles, workflow_run, outbox, lease, *, client):
    payload = value['payload']
    profiles = validate_profiles(profiles)
    client = client or MicrosoftDefender(logging, request_budget=4)
    try:
        current = client.get_alert(payload['alert_id'])
    except MDEError as error:
        if error.status_code not in {404, 410}:
            raise
        return _save_rejection_receipt(value, outbox, lease, 'alert_missing')
    if not active_alert(current) or current.get('detectionSource') != payload['alert_source']:
        return _reject(
            value,
            outbox,
            lease,
            client,
            'Alert is no longer an active MDE AV/EDR alert.',
            current=current,
        )
    available = alert_objects(current, payload['machine_os_platform'])
    selected = payload['selected_evidence']
    if current.get('id') != payload['alert_id'] or any(item not in available for item in selected):
        return _reject(
            value,
            outbox,
            lease,
            client,
            'Selected evidence changed. Check evidence and add a new command.',
            current=current,
        )
    frozen = {**payload, 'analysis_options': profiles[payload['machine_os_platform']]}
    if len(json.dumps(frozen, ensure_ascii=False).encode()) > MAX_QUEUE_BYTES:
        return _reject(
            value,
            outbox,
            lease,
            client,
            'Manual job is too large. Select fewer objects.',
            current=current,
        )
    value.update(payload=frozen, workflow_run=workflow_run, dispatch_prepared_at=utc_now())
    lease.renew()
    # Freeze options before the first potentially successful queue write.
    outbox.save(value)
    return None


def _reject(value, outbox, lease, client, reason, *, current=None):
    value = {
        'job_id': value['job_id'],
        'fingerprint': value['fingerprint'],
        'state': 'rejected',
        'alert_id': value['payload']['alert_id'],
        'error': reason,
    }
    lease.renew()
    outbox.save(value)
    return _finish_rejection(value, outbox, lease, client, current)


def _finish_rejection(value, outbox, lease, client, current=None):
    job_id = value['job_id']
    client = client or MicrosoftDefender(logging, request_budget=4)
    alert_id = value['alert_id']
    reply = post_once(
        client,
        alert_id,
        'ANY.RUN: Request rejected before analysis. ' + value['error'],
        f'[ANYRUN-DISPATCH {job_id}]',
        before_post=lease.renew,
        current=current,
        allow_missing=True,
    )
    notification = 'alert_missing' if reply is None else 'posted'
    return _save_rejection_receipt(value, outbox, lease, notification)


def _save_rejection_receipt(value, outbox, lease, notification):
    job_id = value['job_id']
    lease.renew()
    outbox.save(
        {
            'job_id': job_id,
            'fingerprint': value['fingerprint'],
            'state': 'rejected',
            'notification': notification,
        }
    )
    outbox.clear_pending(job_id)
    return {'job_id': job_id, 'dispatch_state': 'rejected'}
