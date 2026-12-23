import base64
import json
import os
import re
import time
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from itertools import batched
from urllib.parse import quote, urlencode
from uuid import uuid4

import requests
from anyrun import RunTimeException
from azure.storage.blob import BlobSasPermissions, BlobServiceClient, generate_blob_sas
from requests_toolbelt.multipart.encoder import MultipartEncoder

from .api_errors import MDEError
from .config import Config
from .mde_http import MdeHttp, retry_at, retry_seconds
from .utils import (
    generate_analysis_summary_comment,
    generate_filepath,
    generate_ioc_comment,
    generate_task_uuid_comment,
    get_env_variable,
    get_task_url,
    sanitize_error_text,
    valid_file_name,
)

LIVE_RESPONSE_PAYLOAD_VERSION = 'v2'
INDICATOR_ACTIONS = ('Audit', 'Block', 'Disabled')


def encode_live_response_payload(
    upload_targets: list[dict[str, str]],
    storage_account_name: str,
    container_name: str,
) -> str:
    """Encode Live Response parameters using a shell-safe, versioned envelope."""
    values = [storage_account_name, container_name]
    for target in upload_targets:
        values.extend((target['filepath'], target['blob_name'], target['sas_token']))
    encoded_values = [
        base64.urlsafe_b64encode(value.encode('utf-8')).decode('ascii').rstrip('=')
        for value in values
    ]
    return '.'.join([LIVE_RESPONSE_PAYLOAD_VERSION, *encoded_values])


class MicrosoftDefender:
    def __init__(self, log, deadline_monotonic=None, *, request_budget=None, session=None):
        self._config = Config
        self._log = log
        self._deadline_monotonic = deadline_monotonic
        self.manual_job_id: str | None = None
        self.deduplicate_comments = False
        self.http = MdeHttp(
            session=session, request_budget=request_budget, deadline_monotonic=deadline_monotonic
        )

    @property
    def tenant(self):
        return self.http.tenant

    @property
    def request_count(self):
        return self.http.request_count

    def _request_json(self, method, path, *, data=None):
        response = self.http.request(method, self._config.DEFENDER_API_BASE_URL + path, data=data)
        if response.status_code >= HTTPStatus.MULTIPLE_CHOICES:
            try:
                code = response.json().get('error', {}).get('code', '')
            except (ValueError, AttributeError):
                code = ''
            raise MDEError(response.status_code, str(code))
        if method == 'PATCH' and (
            response.status_code == HTTPStatus.NO_CONTENT or not response.content
        ):
            return {}
        try:
            result = response.json()
        except ValueError as error:
            raise RuntimeError('Invalid MDE response.') from error
        if not isinstance(result, dict):
            raise RuntimeError('Expected an MDE response object.')
        return result

    def list_alerts_page(
        self,
        *,
        skip=0,
        top=500,
        since=None,
        updated_since=None,
        updated_until=None,
        created_until=None,
    ):
        filters = [
            "(detectionSource eq 'WindowsDefenderAtp' or detectionSource eq 'WindowsDefenderAv')",
            "(status eq 'New' or status eq 'InProgress')",
        ]
        if since:
            filters.append('alertCreationTime ge ' + since)
        if updated_since:
            filters.append('lastUpdateTime ge ' + updated_since)
        if updated_until:
            filters.append('lastUpdateTime le ' + updated_until)
        if created_until:
            filters.append('alertCreationTime le ' + created_until)
        parameters = {'$top': top, '$skip': skip, '$filter': ' and '.join(filters)}
        query = urlencode(parameters)
        data = self._request_json('GET', '/api/alerts?' + query)
        if not isinstance(data.get('value'), list):
            raise ValueError(
                'MDE List alerts returned an unexpected response; cursor was not advanced.'
            )
        return data['value']

    def get_alert(self, alert_id: str) -> dict:
        return self._request_json('GET', '/api/alerts/' + quote(alert_id, safe=''))

    def get_machine_platform(self, machine_id: str) -> str:
        data = self._request_json('GET', '/api/machines/' + quote(machine_id, safe=''))
        platform = data.get('osPlatform', '').lower()
        if 'windows' in platform:
            return 'windows'
        if 'ubuntu' in platform or 'debian' in platform:
            return 'linux'
        raise ValueError('Only Windows, Ubuntu and Debian are supported by the pinned MDE worker.')

    def _generate_sas_token(self, blob_name: str) -> str:
        """Grant the collector temporary write access to one evidence blob."""
        expiry_time = datetime.now(UTC) + timedelta(minutes=30)

        try:
            sas_token = generate_blob_sas(
                account_name=get_env_variable('AzureStorageAccountName'),
                container_name=get_env_variable('AzureBlobContainerName'),
                blob_name=blob_name,
                account_key=get_env_variable('AzureStorageAccountKey'),
                permission=BlobSasPermissions(create=True),
                expiry=expiry_time,
            )
        except Exception as error:
            self._throw_error(
                'Failed to generate SAS token. Please, check your credentials. '
                f'Reason: {sanitize_error_text(error, limit=1000)}.'
            )

        return sas_token

    def get_evidences(self, alert_id: str, machine_os_platform: str) -> tuple[str, dict[str, list]]:
        alert = self.get_alert(alert_id)
        evidences: dict = {'urls': [], 'filenames': [], 'filepaths': []}
        if not (found_evidences := alert.get('evidence')):
            self._throw_error(f'No evidences found in the alert: {alert_id}.')

        for evidence in found_evidences:
            if evidence.get('entityType') == 'File':
                directory = evidence.get('filePath')
                name = evidence.get('fileName')
                if (
                    not isinstance(directory, str)
                    or not directory.strip()
                    or not valid_file_name(name, machine_os_platform)
                ):
                    continue
                evidences['filenames'].append(name)
                evidences['filepaths'].append(
                    generate_filepath(directory, name, machine_os_platform)
                )
            elif evidence.get('entityType') == 'Url':
                evidences['urls'].append(evidence.get('url'))
            else:
                self._log.warning(
                    f'Received not supported evidence entity type: {evidence.get("entityType")}.'
                )

        if not evidences.get('urls') and not evidences.get('filenames'):
            self._throw_error(
                f'No evidences of the type [File, Url] found in the alert: {alert_id}.'
            )

        return alert.get('machineId'), evidences

    def _collection_script(self, platform: str) -> str:
        if platform == 'windows':
            return self._config.PS_SCRIPT_NAME
        if platform == 'linux':
            return self._config.BASH_SCRIPT_NAME
        raise ValueError('Unsupported collection platform.')

    def upload_ps_script_to_library(self, machine_os_platform: str) -> None:
        """Upload the Windows or Linux collection script to the Defender library."""
        url = f'{self._config.DEFENDER_API_BASE_URL}/api/libraryfiles'

        script_name = self._collection_script(machine_os_platform)

        script_path = os.path.join(os.path.dirname(__file__), script_name)

        with open(script_path) as script_file:
            script_content = script_file.read()

        def build_multipart() -> MultipartEncoder:
            return MultipartEncoder(
                fields={
                    'HasParameters': 'true',
                    'OverrideIfExists': 'true',
                    'Description': 'description',
                    'file': (script_name, script_content, 'text/plain'),
                }
            )

        response = self.http.request(
            method='POST',
            url=url,
            data=build_multipart(),
            retry_data_factory=build_multipart,
        )

        if response.status_code >= HTTPStatus.MULTIPLE_CHOICES:
            self._throw_error('Failed to load PowerShell script to the library.', response)

    def execute_ps_script_on_machine(
        self,
        machine_id: str,
        machine_os_platform: str,
        files: list[tuple[str, str]],
        job_id: str,
    ) -> list[tuple[str, str]]:
        """Return the original file names paired with their unique storage blob names."""
        if not files:
            return []

        script_name = self._collection_script(machine_os_platform)

        # Wait before minting the 30-minute SAS tokens so contention does not
        # consume most of their useful lifetime.
        self._wait_run_other_machine_actions(machine_id)

        safe_job_id = re.sub(r'[^A-Za-z0-9-]', '', job_id)[:64]
        upload_targets = []
        blob_targets = []
        for filepath, filename in files:
            extension = re.sub(r'[^A-Za-z0-9.]', '', os.path.splitext(filename)[1])[:16]
            blob_name = f'{safe_job_id}-{uuid4().hex}{extension}'
            upload_targets.append(
                {
                    'filepath': filepath,
                    'blob_name': blob_name,
                    'sas_token': self._generate_sas_token(blob_name),
                }
            )
            blob_targets.append((filename, blob_name))

        payload = encode_live_response_payload(
            upload_targets=upload_targets,
            storage_account_name=get_env_variable('AzureStorageAccountName'),
            container_name=get_env_variable('AzureBlobContainerName'),
        )
        values = f'-payload {payload}'

        live_response_command = {
            'Commands': [
                {
                    'type': 'RunScript',
                    'params': [
                        {
                            'key': 'ScriptName',
                            'value': script_name,
                        },
                        {'key': 'Args', 'value': values},
                    ],
                }
            ],
            'Comment': 'Live response job to submit alerted evidences to the ANY.RUN BlobStorage.',
        }

        live_response_id = self._run_live_response(
            machine_id,
            live_response_command,
            wait_for_slot=False,
        )
        try:
            self._wait_run_script_live_response_job(live_response_id)
        except Exception:
            self.delete_files_from_storage([blob_name for _, blob_name in blob_targets])
            raise
        return blob_targets

    def _get_machine_actions(self, machine_id: str) -> list | None:
        url = (
            f'{self._config.DEFENDER_API_BASE_URL}/api/machineactions'
            f"?$filter=machineId+eq+'{machine_id}'"
        )

        response = self.http.request(method='GET', url=url)

        if response.status_code >= HTTPStatus.MULTIPLE_CHOICES:
            self._throw_error('Failed to get machine actions.', response)

        return response.json().get('value')

    def download_file_from_storage(self, filename: str) -> bytes | None:
        blob_service_client = BlobServiceClient.from_connection_string(
            get_env_variable('AzureStorageConnectionString')
        )
        container_client = blob_service_client.get_container_client(
            get_env_variable('AzureBlobContainerName')
        )

        try:
            file_data = container_client.get_blob_client(filename).download_blob().readall()
        except Exception as error:
            self._log.error(
                'Could not download evidence from Blob Storage: %s: %s',
                type(error).__name__,
                sanitize_error_text(error, limit=1000),
            )
            return None

        try:
            container_client.delete_blob(filename)
        except Exception:
            self._log.warning('Downloaded evidence blob %s but could not delete it.', filename)
        return file_data

    def delete_files_from_storage(self, blob_names: list[str]) -> None:
        """Best-effort cleanup for evidence uploaded before a failed RunScript."""
        if not blob_names:
            return
        try:
            blob_service_client = BlobServiceClient.from_connection_string(
                get_env_variable('AzureStorageConnectionString')
            )
            container_client = blob_service_client.get_container_client(
                get_env_variable('AzureBlobContainerName')
            )
            for blob_name in blob_names:
                try:
                    container_client.delete_blob(blob_name, delete_snapshots='include')
                except Exception:
                    self._log.warning(
                        'Could not clean up evidence blob %s after a failed Live Response action.',
                        blob_name,
                    )
        except Exception as error:
            self._log.error(
                'Could not initialize Blob Storage cleanup after Live Response failure: %s: %s',
                type(error).__name__,
                sanitize_error_text(error, limit=1000),
            )

    def download_file_from_machine(self, machine_id: str, filepath: str) -> bytes | None:
        live_response_command = {
            'Commands': [
                {
                    'type': 'GetFile',
                    'params': [
                        {
                            'key': 'Path',
                            'value': filepath,
                        }
                    ],
                }
            ],
            'Comment': 'Live response job to submit alerted evidences to the ANY.RUN Sandbox.',
        }

        live_response_id = self._run_live_response(machine_id, live_response_command)

        if not (machine_action := self._wait_run_script_live_response_job(live_response_id)):
            return None

        for command in machine_action.get('commands'):
            if command.get('command').get('type') == 'GetFile':
                file_url = self._get_file_download_link(command.get('index'), live_response_id)
                return self._download_file_by_link(file_url)
        return None

    def _post_analysis_comment(self, alert_id, text, identity):
        if self.manual_job_id is None:
            self.add_comment(alert_id, text)
            return
        from .manual_comments import post_once

        post_once(self, alert_id, text, f'{self.manual_job_id}:{identity}')

    def add_task_reference_comment(
        self,
        alert_id: str,
        evidence: str,
        task_uuid: str | None = None,
    ) -> None:
        comment = generate_task_uuid_comment(evidence, task_uuid)
        self._post_analysis_comment(alert_id, comment, f'{task_uuid}:started')

    def add_ioc_comment(self, alert_id: str, indicators: list[dict] | None = None) -> None:
        sorted_indicators = sorted(indicators or [], key=lambda indicator: indicator['reputation'])

        for chunk in batched(sorted_indicators, 10):
            comment = generate_ioc_comment(chunk)
            self.add_comment(alert_id, comment)

    def add_summary_comment(self, alert_id: str, analysis: dict) -> None:
        task_url = analysis['task_url']
        comment = generate_analysis_summary_comment(
            analysis['evidence'],
            analysis['verdict'],
            analysis.get('threat_score'),
            task_url,
            indicators_imported=not analysis.get('indicator_import_disabled'),
            tags=analysis.get('tags'),
        )
        self._post_analysis_comment(alert_id, comment, f'{task_url}:result')

    def add_comment(self, alert_id: str, comment: str, *, checked=False) -> dict:
        if not checked and self.deduplicate_comments:
            alert = self.get_alert(alert_id)
            if any(item.get('comment') == comment for item in (alert.get('comments') or [])):
                return alert
        return self._request_json(
            'PATCH',
            '/api/alerts/' + quote(alert_id, safe=''),
            data=json.dumps({'comment': comment}),
        )

    def _get_file_download_link(self, live_response_index: int, live_response_id: str) -> str:
        url = (
            f'{self._config.DEFENDER_API_BASE_URL}/api/machineactions/{live_response_id}/'
            f'GetLiveResponseResultDownloadLink(index={live_response_index})'
        )

        response = self.http.request(method='GET', url=url)

        if response.status_code >= HTTPStatus.MULTIPLE_CHOICES:
            self._throw_error(
                f'Failed to retrieve file download url. '
                f'Live response index: {live_response_index}. '
                f'Live response ID: {live_response_id}.',
                response,
            )

        return response.json().get('value')

    def _download_file_by_link(self, download_link) -> bytes | None:
        response = self.http.download(download_link)

        if response.status_code >= HTTPStatus.MULTIPLE_CHOICES:
            self._log.warning(
                'Failed to download the Live Response result. HTTP status: %s.',
                response.status_code,
            )
            return None

        return response.content or b''

    def _cancel_machine_action(self, action_id: str) -> None:
        url = f'{self._config.DEFENDER_API_BASE_URL}/api/machineactions/{action_id}/cancel'
        payload = {'Comment': 'Live response action was cancelled by ANY.RUN Logic App request.'}

        response = self.http.request('POST', url=url, data=json.dumps(payload))

        if response.status_code >= HTTPStatus.MULTIPLE_CHOICES:
            self._throw_error(f'Failed to cancel machine action: {action_id}', response)

    def _get_live_response_action_info(self, live_response_id: str) -> dict | None:
        """Return None while a newly created Live Response action is still becoming visible."""
        url = f'{self._config.DEFENDER_API_BASE_URL}/api/machineactions/{live_response_id}'

        response = self.http.request(method='GET', url=url)

        if response.status_code == HTTPStatus.NOT_FOUND:
            try:
                error_code = (response.json().get('error') or {}).get('code')
            except (AttributeError, TypeError, ValueError):
                error_code = None
            if error_code == 'ResourceNotFound':
                return None

        if response.status_code >= HTTPStatus.MULTIPLE_CHOICES:
            self._throw_error('Failed to retrieve live response action info.', response)

        return response.json()

    def _run_live_response(
        self,
        machine_id: str,
        live_response_command: dict,
        wait_for_slot: bool = True,
    ) -> str:
        """Start a Live Response command and optionally wait for the machine slot."""
        if wait_for_slot:
            self._wait_run_other_machine_actions(machine_id)

        url = f'{self._config.DEFENDER_API_BASE_URL}/api/machines/{machine_id}/runliveresponse'

        self._log.info(f'Run live response job on machine: {machine_id}.')
        for attempt in range(1, self._config.LIVE_RESPONSE_SUBMIT_RETRIES + 1):
            response = self.http.request(
                method='POST',
                url=url,
                data=json.dumps(live_response_command),
                handle_throttle=False,  # Only this operation knows when submission was declined.
            )
            response_text = response.text or ''
            retryable = response.status_code == HTTPStatus.TOO_MANY_REQUESTS or (
                response.status_code == HTTPStatus.BAD_REQUEST
                and 'ActiveRequestAlreadyExists' in response_text
            )
            if response.status_code < HTTPStatus.MULTIPLE_CHOICES:
                live_response_id = response.json().get('id')
                if not live_response_id:
                    self._throw_error(
                        'Live Response response did not include an action ID.', response
                    )
                self._log.info(
                    'Live Response action %s accepted; '
                    'waiting %s seconds before the first status check.',
                    live_response_id,
                    self._config.LIVE_RESPONSE_INITIAL_DELAY_SECONDS,
                )
                time.sleep(self._config.LIVE_RESPONSE_INITIAL_DELAY_SECONDS)
                return live_response_id
            if not retryable or attempt == self._config.LIVE_RESPONSE_SUBMIT_RETRIES:
                self._throw_error('Failed to execute live response job.', response)

            retry_after = response.headers.get('Retry-After') if response.headers else None
            delay = min(self._config.ACTION_TIMEOUT * attempt, 120)
            if retry_after:
                delay = max(self._config.ACTION_TIMEOUT, retry_seconds(retry_at(retry_after)))
            if (
                self._deadline_monotonic is not None
                and time.monotonic() + delay >= self._deadline_monotonic
            ):
                self._throw_error('Live Response retry exceeds the job deadline.', response)
            self._log.warning(
                'Live Response is busy or throttled; retrying in %s seconds (%s/%s).',
                delay,
                attempt,
                self._config.LIVE_RESPONSE_SUBMIT_RETRIES,
            )
            time.sleep(delay)

        raise AssertionError('unreachable')

    def _wait_run_other_machine_actions(self, machine_id: str) -> None:
        self._log.info('Check if other live response jobs are active.')
        deadline = self._bounded_deadline(self._config.LIVE_RESPONSE_WAIT_SECONDS)

        while True:
            machine_actions = self._get_machine_actions(machine_id)

            if not machine_actions:
                self._log.info('No active live response jobs found.')
                return

            active_actions = [
                action
                for action in machine_actions
                if action.get('type') == 'LiveResponse'
                and action.get('status') in ('Pending', 'InProgress')
            ]
            if not active_actions:
                return

            if time.monotonic() >= deadline:
                self._throw_error(
                    'Timed out waiting for another Live Response session to finish. '
                    'The existing session was left untouched.'
                )

            self._log.info('Waiting for %s active Live Response action(s).', len(active_actions))
            time.sleep(self._config.ACTION_TIMEOUT)

    def _wait_run_script_live_response_job(self, live_response_id: str) -> dict:
        deadline = self._bounded_deadline(self._config.LIVE_RESPONSE_WAIT_SECONDS)
        visibility_deadline = None
        while True:
            machine_action = self._get_live_response_action_info(live_response_id)
            if machine_action is None:
                now = time.monotonic()
                if visibility_deadline is None:
                    visibility_deadline = min(
                        deadline,
                        now + self._config.LIVE_RESPONSE_VISIBILITY_WAIT_SECONDS,
                    )
                if now >= visibility_deadline:
                    self._throw_error(
                        'Live Response action was created but did not become visible through '
                        f'the machineactions API within '
                        f'{self._config.LIVE_RESPONSE_VISIBILITY_WAIT_SECONDS} seconds. '
                        f'Action ID: {live_response_id}.'
                    )
                self._log.warning(
                    'Live Response action %s is not visible through machineactions yet; '
                    'retrying in %s seconds.',
                    live_response_id,
                    self._config.LIVE_RESPONSE_VISIBILITY_POLL_SECONDS,
                )
                time.sleep(self._config.LIVE_RESPONSE_VISIBILITY_POLL_SECONDS)
                continue

            visibility_deadline = None
            status = machine_action.get('status')

            if status == 'Succeeded':
                return machine_action
            if status in ['Cancelled', 'TimeOut', 'Failed']:
                self._throw_error(
                    f'Live Response failed with status {status}. Action ID: {live_response_id}.'
                )

            if time.monotonic() >= deadline:
                try:
                    self._cancel_machine_action(live_response_id)
                except Exception as error:
                    self._log.error(
                        'Failed to cancel timed-out Live Response action %s: %s: %s',
                        live_response_id,
                        type(error).__name__,
                        sanitize_error_text(error, limit=1000),
                    )
                self._throw_error(
                    f'Live Response exceeded {self._config.LIVE_RESPONSE_WAIT_SECONDS} seconds. '
                    f'Action ID: {live_response_id}.'
                )

            time.sleep(self._config.ACTION_TIMEOUT)

    def get_indicator_action(self) -> str:
        """
        Returns the configured Defender action for Sandbox IOCs.

        Audit and Block import indicators with alerts. Disabled keeps IOCs only
        in alert comments and the ANY.RUN report.
        """
        indicator_action = get_env_variable('DefenderIndicatorAction', default='Audit')
        if indicator_action not in INDICATOR_ACTIONS:
            raise ValueError('DefenderIndicatorAction must be Audit, Block or Disabled.')
        return indicator_action

    def submit_indicators(self, indicators: list[dict], task_uuid: str) -> list[dict]:
        url = f'{self._config.DEFENDER_API_BASE_URL}/api/indicators/import'
        indicator_action = self.get_indicator_action()
        if indicator_action == 'Disabled':
            raise ValueError('Indicator import into Microsoft Defender is disabled.')

        payload = {
            'Indicators': [
                {
                    'indicatorValue': indicator.get('ioc'),
                    'title': 'IoC from ANY.RUN Sandbox',
                    'description': get_task_url(task_uuid),
                    'action': indicator_action,
                    'generateAlert': True,
                    'severity': {1: 'Medium', 2: 'High'}.get(indicator.get('reputation')),
                    'indicatorType': {
                        'sha256': 'FileSha256',
                        'ip': 'IpAddress',
                        'domain': 'DomainName',
                        'url': 'Url',
                    }.get(indicator.get('type')),
                }
                for indicator in indicators
            ]
        }

        response = self.http.request('POST', url=url, data=json.dumps(payload))

        if response.status_code >= HTTPStatus.MULTIPLE_CHOICES:
            self._throw_error('Failed to submit indicators.', response)

        results = response.json().get('value') or []
        if len(results) != len(payload['Indicators']):
            self._throw_error(
                'Defender returned an incomplete Sandbox indicator import result.',
                response,
            )
        failures = [result for result in results if result.get('isFailed')]
        if failures:
            self._log.error(
                'Defender rejected %s Sandbox indicators: %s',
                len(failures),
                json.dumps(
                    [
                        {
                            'indicator': item.get('indicator'),
                            'failureReason': item.get('failureReason'),
                        }
                        for item in failures[:10]
                    ],
                    ensure_ascii=False,
                ),
            )
        self._log.info(
            'Sandbox indicator import completed: accepted=%s, rejected=%s.',
            len(results) - len(failures),
            len(failures),
        )
        return failures

    def _bounded_deadline(self, seconds: int) -> float:
        operation_deadline = time.monotonic() + seconds
        if self._deadline_monotonic is None:
            return operation_deadline
        return min(operation_deadline, self._deadline_monotonic)

    def _throw_error(self, error_message: str, response: requests.Response | None = None) -> None:
        safe_message = sanitize_error_text(error_message, limit=1500)
        self._log.error(safe_message)

        if response is not None:
            safe_response = sanitize_error_text(response.text, limit=1000)
            raise RunTimeException(
                f'{safe_message} Response: {safe_response}', response.status_code
            )
        raise RunTimeException(safe_message)
