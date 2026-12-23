import hashlib
import logging as log
import math
import time
from collections.abc import Callable
from http import HTTPStatus

from anyrun import RunTimeException

from .api_errors import SandboxAPIError, SandboxTransportError, SubmissionRejected
from .config import Config
from .defender import MicrosoftDefender
from .sandbox_client import BoundedLinuxConnector, BoundedWindowsConnector
from .timestamps import utc_now
from .utils import (
    clear_indicators,
    display_url,
    get_anyrun_base_domain,
    get_env_variable,
    get_task_url,
    prepare_url_analysis_options,
    sanitize_error_text,
)

COMPLETE_PERCENT = 100
StatusCallback = Callable[[str, dict[str, object]], None]


class RecoveryRequired(RuntimeError):
    """A paid POST may have succeeded; automatic resubmission is unsafe."""


def _evidence_key(analysis_type: str, value: str) -> str:
    # Hash full identity, including URL query. Display text is not identity.
    if analysis_type == 'file':
        value = value.replace('\\', '/')
    return hashlib.sha256(f'{analysis_type}:{value}'.encode()).hexdigest()


def process_alert(
    job_id: str,
    alert_id: str,
    alert_source: str,
    machine_os_platform: str,
    analysis_options: dict[str, str | int | bool],
    *,
    deadline_monotonic: float | None = None,
    status_callback: StatusCallback | None = None,
    checkpoint_callback: StatusCallback | None = None,
    resume_state: dict | None = None,
    selected_evidence: list[dict] | None = None,
) -> list[dict[str, object]]:
    """Resume saved tasks before collecting any new evidence."""
    if selected_evidence is not None:
        from .selection import resolve_selection, validate_selection

        selected_evidence = validate_selection(selected_evidence, machine_os_platform)
    _check_deadline(deadline_monotonic)
    defender = MicrosoftDefender(log, deadline_monotonic=deadline_monotonic)
    defender.manual_job_id = job_id if selected_evidence is not None else None
    defender.get_indicator_action()  # Validate the IOC setting before paid submissions.
    state = resume_state or {}
    defender.deduplicate_comments = bool(state.get('work_started_at'))

    def analyse(kind, **evidence):
        return setup_anyrun_connector(
            kind,
            alert_id,
            machine_os_platform,
            analysis_options.copy(),
            defender,
            deadline_monotonic=deadline_monotonic,
            status_callback=status_callback,
            checkpoint_callback=checkpoint_callback,
            **evidence,
        )

    results, processed = _resume_analyses(state, analyse)
    if results and len(results) >= state.get('evidence_count', math.inf):
        return results
    if None in processed:
        raise RecoveryRequired(
            'A saved task has no evidence key. Verify its identity before submitting more evidence.'
        )

    if selected_evidence is None:
        machine_id, evidences = defender.get_evidences(alert_id, machine_os_platform)
        expected_hashes = {}
    else:
        machine_id, evidences, expected_hashes = resolve_selection(
            defender, alert_id, machine_os_platform, alert_source, selected_evidence
        )
    files = _file_pairs(evidences)
    urls = list(dict.fromkeys(evidences.get('urls') or []))
    _emit_status(status_callback, 'collecting_evidence', evidence_count=len(files) + len(urls))
    pending = [pair for pair in files if _evidence_key('file', pair[0]) not in processed]
    for path, filename, content in _collect_files(
        defender,
        pending,
        machine_id,
        alert_id=alert_id,
        source=alert_source,
        platform=machine_os_platform,
        job_id=job_id,
        deadline=deadline_monotonic,
    ):
        if not content:
            defender.add_comment(
                alert_id, f'Requested file: {_file_basename(filename)} was not found.'
            )
            continue
        if selected_evidence is not None:
            from .selection import verify_file_hash

            verify_file_hash(content, expected_hashes.get(path))
        _emit_status(
            status_callback,
            'evidence_collected',
            evidence_type='file',
            evidence=_file_basename(filename),
            sha256=hashlib.sha256(content).hexdigest(),
        )
        result = analyse(
            'file',
            file=content,
            filename=_file_basename(filename),
            evidence_key=_evidence_key('file', path),
        )
        if result:
            results.append(result)
    results.extend(_analyse_urls(urls, processed, analyse, deadline_monotonic))
    return results


def _analyse_urls(urls, processed, analyse, deadline_monotonic):
    for url in urls:
        key = _evidence_key('url', url)
        if key in processed:
            continue
        _check_deadline(deadline_monotonic)
        result = analyse('url', url=url, evidence_key=key)
        if result:
            yield result


def _saved_tasks(state):
    saved = list(state.get('analyses') or [])
    latest = state.get('latest_analysis')
    if isinstance(latest, dict) and not any(
        item.get('task_uuid') == latest.get('task_uuid')
        and item.get('evidence_key') == latest.get('evidence_key')
        for item in saved
    ):
        saved.append(latest)
    for item in saved:
        if item.get('task_uuid'):
            yield item
        elif (
            item.get('submission_rejected')
            and item.get('submission_http_status') != HTTPStatus.TOO_MANY_REQUESTS
        ):
            raise SubmissionRejected(
                f'ANY.RUN rejected submission with HTTP {item.get("submission_http_status")}.'
            )
        elif item.get('submission_intent') or state.get('stage') == 'submitting_to_anyrun':
            raise RecoveryRequired(
                'A submission may have created a paid ANY.RUN task, but its UUID was not saved. '
                'Check ANY.RUN history and restore the UUID; automatic resubmission is disabled.'
            )


def _resume_analyses(state, analyse):
    results, processed = [], set()
    for item in _saved_tasks(state):
        processed.add(item.get('evidence_key') or None)
        if not item.get('enriched'):
            item = analyse(
                str(item['analysis_type']), filename=str(item.get('evidence', '')), resume_item=item
            )
        if item:
            results.append(item)
    return results, processed


def _file_pairs(evidences):
    names = evidences.get('filenames') or []
    return list(
        dict.fromkeys(
            (path, names[index] if index < len(names) else _file_basename(path))
            for index, path in enumerate(evidences.get('filepaths') or [])
        )
    )


def _collect_files(defender, pending, machine_id, *, alert_id, source, platform, job_id, deadline):
    if not pending:
        return
    if source == 'WindowsDefenderAv':
        defender.upload_ps_script_to_library(platform)
        targets = defender.execute_ps_script_on_machine(machine_id, platform, pending, job_id)
        if len(pending) != len(targets):
            raise RuntimeError('Live Response returned a different number of file targets.')
        for (path, _), (filename, blob_name) in zip(pending, targets, strict=True):
            yield path, filename, defender.download_file_from_storage(blob_name)
    elif source == 'WindowsDefenderAtp':
        for path, filename in pending:
            _check_deadline(deadline)
            try:
                content = defender.download_file_from_machine(machine_id, path)
            except RunTimeException as error:
                message = (
                    f'Requested file: {_file_basename(path)} '
                    f'could not be collected: {sanitize_error_text(error, limit=1000)}'
                )
                log.warning(message)
                defender.add_comment(alert_id, message[:1500])
                continue
            yield path, filename, content


def setup_anyrun_connector(
    analysis_type,
    alert_id,
    machine_os_platform,
    analysis_options,
    ms_defender,
    *,
    deadline_monotonic=None,
    **analysis,
):
    connector_type = {'windows': BoundedWindowsConnector, 'linux': BoundedLinuxConnector}.get(
        machine_os_platform
    )
    if connector_type is None:
        return None
    with connector_type(
        api_key=get_env_variable('ANYRUN_API_KEY'),
        integration=Config.VERSION,
        root_url=get_anyrun_base_domain(),
        deadline_monotonic=deadline_monotonic,
    ) as connector:
        return process_analysis(
            analysis_type,
            alert_id,
            connector,
            analysis_options,
            ms_defender,
            deadline_monotonic=deadline_monotonic,
            **analysis,
        )


def process_analysis(
    analysis_type,
    alert_id,
    connector,
    analysis_options,
    ms_defender,
    *,
    file=None,
    filename=None,
    url=None,
    deadline_monotonic=None,
    status_callback=None,
    checkpoint_callback=None,
    resume_item=None,
    evidence_key=None,
) -> dict[str, object]:
    _check_deadline(deadline_monotonic)
    if resume_item:
        item = dict(resume_item)
        value = str(item.get('evidence') or '')
    else:
        value = filename if analysis_type == 'file' else url
        item = {
            'analysis_type': analysis_type,
            'evidence_key': evidence_key or _evidence_key(analysis_type, value or ''),
        }
    item['evidence'] = _display_evidence(analysis_type, value)
    if item.get('enriched'):
        return item

    # Fresh analyses cannot have comments from this task yet. On recovery the
    # previous PATCH may have succeeded before its checkpoint was saved, so
    # preserve the GET check for every unfinished comment operation.
    ms_defender.deduplicate_comments = resume_item is not None

    def save(stage):
        item['stage'] = stage
        if checkpoint_callback is not None:
            checkpoint_callback(stage, dict(item))
        else:
            _emit_status(status_callback, stage, latest_analysis=dict(item))

    if not item.get('task_uuid'):
        if resume_item:
            raise RecoveryRequired(
                'Cannot resubmit an uncertain paid analysis without its task UUID.'
            )
        _submit_analysis(
            item, save, connector, analysis_options, file=file, filename=filename, url=url
        )
    task_uuid = item['task_uuid']
    if not item.get('reference_commented'):
        ms_defender.add_task_reference_comment(alert_id, item['evidence'], task_uuid=task_uuid)
        item['reference_commented'] = True
        save('submitted_to_anyrun')
    if not item.get('verdict'):
        save('waiting_for_verdict')
        report = _wait_for_report(
            connector,
            task_uuid,
            int(analysis_options.get('opt_timeout', 240)),
            deadline_monotonic,
            status_callback,
        )
        _record_verdict(item, report)
        save('verdict_received')
    _check_deadline(deadline_monotonic)
    _enrich_alert(item, save, connector, ms_defender, alert_id)
    item['enriched'] = True
    save('analysis_completed')
    return item


def _submit_analysis(item, save, connector, analysis_options, *, file, filename, url):
    if file is not None:
        item['sha256'] = hashlib.sha256(file).hexdigest()
    item['submission_intent'] = True
    item['submission_started_at'] = utc_now()
    save('submitting_to_anyrun')  # A failed checkpoint prevents the paid POST.
    try:
        if item['analysis_type'] == 'file':
            analysis_options.pop('obj_ext_browser', None)
            task_uuid = connector.run_file_analysis(
                file_content=file, filename=filename, **analysis_options
            )
        else:
            task_uuid = connector.run_url_analysis(
                obj_url=url, **prepare_url_analysis_options(analysis_options)
            )
    except SandboxAPIError as error:
        if error.status_code in {400, 401, 403, 413, 422, 429}:
            # Only an explicit rejection permits clearing the intent. A
            # failed persistence here must still leave recovery fail-closed.
            item.update(
                submission_intent=False,
                submission_rejected=True,
                submission_http_status=error.status_code,
            )
            save('submission_rejected')
            if error.status_code != HTTPStatus.TOO_MANY_REQUESTS:
                raise SubmissionRejected(str(error)) from error
            raise  # Rate limit: the next queue delivery may retry the POST.
        item['submission_http_status'] = error.status_code
        save('submitting_to_anyrun')
        raise RecoveryRequired(
            f'HTTP {error.status_code} submission outcome is uncertain; '
            'check ANY.RUN history before recovery.'
        ) from error
    except Exception as error:
        # Includes timeouts, transport failures, malformed successful
        # responses and unclassified errors. Never pay again automatically.
        raise RecoveryRequired(
            'Submission outcome is uncertain; check ANY.RUN history before recovery.'
        ) from error
    if not task_uuid:
        raise RecoveryRequired(
            'ANY.RUN submission did not return a task UUID; do not resubmit automatically.'
        )
    item.update(task_uuid=str(task_uuid), task_url=get_task_url(task_uuid), submitted_at=utc_now())
    save('submitted_to_anyrun')


def _sandbox_tags(report: dict) -> list[str]:
    """TagsDto contains plain strings or objects with a user-supplied flag."""
    entries = _report_value(report, 'data', 'analysis', 'tags')
    if not isinstance(entries, list):
        return []
    tags = []
    seen = set()
    for entry in entries:
        if isinstance(entry, dict):
            if entry.get('users') is not False:
                continue
            entry = entry.get('tag')
        if not isinstance(entry, str):
            continue
        tag = ' '.join(entry.split())
        if tag and tag.casefold() not in seen:
            seen.add(tag.casefold())
            tags.append(tag)
    return tags


def _record_verdict(item, report):
    url = _report_value(report, 'data', 'analysis', 'permanentUrl')
    if not isinstance(url, str) or not url.startswith(f'https://app.{get_anyrun_base_domain()}/'):
        url = get_task_url(item['task_uuid'])
    verdict = _report_value(report, 'data', 'analysis', 'scores', 'verdict')
    item.update(
        verdict=verdict['threatLevelText'],
        threat_score=verdict.get('score'),
        tags=_sandbox_tags(report),
        task_url=_display_evidence('url', url),
    )


def _enrich_alert(item, save, connector, ms_defender, alert_id):
    task_uuid = item['task_uuid']
    indicators = connector.get_analysis_report(task_uuid, report_format='ioc')
    valid = clear_indicators(indicators) or []
    if not item.get('ioc_imported'):
        # Microsoft requires alerts for Audit, so the only quiet option is to
        # keep IOCs out of Defender and report them in alert comments only.
        import_enabled = ms_defender.get_indicator_action() != 'Disabled'
        rejected = (
            (ms_defender.submit_indicators(valid, task_uuid) or [])
            if valid and import_enabled
            else []
        )
        item.update(
            indicators_count=len(valid),
            rejected_indicators_count=len(rejected),
            ioc_imported=True,
            indicator_import_disabled=not import_enabled,
        )
        save('enriching_alert')
    if item.get('rejected_indicators_count') and not item.get('ioc_rejections_commented'):
        ms_defender.add_comment(
            alert_id,
            f'Microsoft Defender rejected {item["rejected_indicators_count"]} of '
            f'{item["indicators_count"]} indicators produced by ANY.RUN task {task_uuid}. '
            'See Function App logs for failure reasons.',
        )
        item['ioc_rejections_commented'] = True
        save('enriching_alert')
    if valid and not item.get('ioc_commented'):
        ms_defender.add_ioc_comment(alert_id, valid)
        item['ioc_commented'] = True
        save('enriching_alert')
    if not item.get('summary_commented'):
        ms_defender.add_summary_comment(alert_id, item)
        item['summary_commented'] = True
        save('enriching_alert')


def _poll_report(connector, task_uuid, wait_deadline, deadline_monotonic, consecutive_errors):
    previous_deadline = getattr(connector, 'request_deadline', None)
    connector.request_deadline = (
        min(wait_deadline, deadline_monotonic) if deadline_monotonic is not None else wait_deadline
    )
    try:
        report = connector.get_analysis_report(task_uuid, report_format='json')
        consecutive_errors = 0
    except (SandboxAPIError, SandboxTransportError, TimeoutError) as error:
        retryable = not isinstance(error, SandboxAPIError) or (
            error.status_code in {404, 409, 425, 429} or error.status_code in range(500, 600)
        )
        consecutive_errors += 1
        if not retryable or consecutive_errors >= Config.REPORT_TRANSIENT_ERROR_LIMIT:
            raise
        log.warning(
            'Report polling for task %s delayed (%s/%s): %s.',
            task_uuid,
            consecutive_errors,
            Config.REPORT_TRANSIENT_ERROR_LIMIT,
            type(error).__name__,
        )
        report = None
    finally:
        connector.request_deadline = previous_deadline
    return report, consecutive_errors


def _wait_for_report(
    connector, task_uuid, analysis_timeout_seconds, deadline_monotonic=None, status_callback=None
):
    """Poll bounded HTTP requests; never enter the SDK's SSE iterator."""
    wait_deadline = time.monotonic() + analysis_timeout_seconds + Config.VERDICT_WAIT_MARGIN_SECONDS
    last_log = -math.inf
    last_progress = None
    last_progress_at = -math.inf
    consecutive_errors = 0
    while True:
        _check_deadline(deadline_monotonic)
        if time.monotonic() >= wait_deadline:
            raise TimeoutError(f'ANY.RUN verdict for task {task_uuid} was not available in time.')
        report, consecutive_errors = _poll_report(
            connector, task_uuid, wait_deadline, deadline_monotonic, consecutive_errors
        )
        verdict = _report_value(report, 'data', 'analysis', 'scores', 'verdict', 'threatLevelText')
        # SDK confirms the verdict path. Status/remaining are optional API hints.
        status = _report_value(report, 'data', 'status')
        if status is None:
            status = _report_value(report, 'data', 'analysis', 'status')
        remaining = _remaining_seconds(report)
        active = str(status).upper() in {'RUNNING', 'PREPARING', 'PENDING'} or (
            isinstance(status, (int, float)) and 0 <= status < COMPLETE_PERCENT
        )
        if str(status).upper() in {'FAILED', '-1'}:
            raise RuntimeError(f'ANY.RUN task {task_uuid} failed.')
        # A provisional verdict is not proof of completion. Elapsed opt_timeout
        # cannot prove it either (preparation/manual extensions). Missing or
        # unknown status fails closed; require a positive completion signal.
        finished = str(status).upper() in {'DONE', 'COMPLETED', '100'}
        if verdict and finished and remaining in (None, 0):
            _check_deadline(deadline_monotonic)
            return report
        now = time.monotonic()
        if remaining is not None and remaining > 0:
            wait_deadline = max(wait_deadline, now + remaining + Config.VERDICT_WAIT_MARGIN_SECONDS)
        elif active:
            # Accommodate manual extension when this report omits remaining.
            # The overall persisted 90-minute job budget still applies.
            wait_deadline = max(wait_deadline, now + Config.VERDICT_WAIT_MARGIN_SECONDS)
        progress = {'anyrun_task_status': status, 'anyrun_seconds_remaining': remaining}
        if progress != last_progress and (
            status != (last_progress or {}).get('anyrun_task_status')
            or now - last_progress_at >= Config.HEARTBEAT_SECONDS
        ):
            _emit_status(status_callback, 'waiting_for_verdict', **progress)
            last_progress, last_progress_at = progress, now
        if now - last_log >= Config.HEARTBEAT_SECONDS:
            log.info(
                'Waiting for ANY.RUN task %s: %s, remaining %s s.', task_uuid, status, remaining
            )
            last_log = now
        limit = (
            min(wait_deadline, deadline_monotonic)
            if deadline_monotonic is not None
            else wait_deadline
        )
        time.sleep(max(0, min(Config.VERDICT_POLL_SECONDS, limit - time.monotonic())))


def _remaining_seconds(report):
    for path in [
        ('data', 'remaining'),
        ('data', 'seconds_remaining'),
        ('data', 'analysis', 'remaining'),
    ]:
        value = _report_value(report, *path)
        if value is not None:
            try:
                value = float(value)
                return max(0, value) if math.isfinite(value) else None
            except (ValueError, TypeError):
                pass
    return None


def _check_deadline(deadline_monotonic):
    if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
        raise RunTimeException(
            'ANY.RUN analysis exceeded the 90-minute job time budget; '
            'remaining evidence was not submitted.'
        )


def _emit_status(callback, state, **details):
    if callback is not None:
        callback(state, details)


def _display_evidence(analysis_type, value):
    if analysis_type == 'file':
        return _file_basename(value or 'unnamed-file')[:260]
    return display_url(value or '')[:500]


def _file_basename(filename):
    return str(filename).replace('\\', '/').rsplit('/', 1)[-1]


def _report_value(report, *path):
    value = report
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value
