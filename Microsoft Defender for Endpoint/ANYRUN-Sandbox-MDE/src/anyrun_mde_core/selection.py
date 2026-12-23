"""Validate explicit selections against the current MDE alert."""

import hashlib
import json
import re
from urllib.parse import urlsplit

from .api_errors import MDEError
from .utils import generate_filepath, valid_file_name

MAX_SELECTION = 10
MAX_SELECTION_BYTES = 45_000
MAX_FIELD_LENGTH = 8192


class SelectionRejected(ValueError):
    """The selected evidence can no longer be collected as requested."""


def identity(item: dict) -> str:
    return json.dumps(item, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def validate_selection(items, platform: str | None = None) -> list[dict]:
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_SELECTION:
        raise ValueError(
            f'selected_evidence must contain 1 to {MAX_SELECTION} explicit File/Url objects.'
        )
    result = []
    for item in items:
        normalized = _normalize_item(item, platform)
        if normalized not in result:
            result.append(normalized)
    if len(json.dumps(result, ensure_ascii=False).encode('utf-8')) > MAX_SELECTION_BYTES:
        raise ValueError('Selected evidence exceeds the queue message budget.')
    return result


def _normalize_item(item, platform):
    if not isinstance(item, dict):
        raise ValueError('Each selected evidence must be an object.')
    kind = item.get('type')
    fields = ['machineId', 'filePath', 'fileName'] if kind == 'File' else ['machineId', 'url']
    if kind not in {'File', 'Url'}:
        raise ValueError('Only File and Url evidence can be selected.')
    normalized = {'type': kind}
    for field in fields:
        value = item.get(field)
        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value) > MAX_FIELD_LENGTH
            or any(c in value for c in '\r\n\x00')
        ):
            raise ValueError(f'Invalid selected evidence field: {field}.')
        normalized[field] = value
    if kind == 'File':
        if not valid_file_name(normalized['fileName'], platform):
            raise SelectionRejected('Invalid file name for this device. Select a different file.')
        sha256 = item.get('sha256') or ''
        if sha256 and (not isinstance(sha256, str) or not re.fullmatch(r'[a-fA-F0-9]{64}', sha256)):
            raise ValueError('Invalid SHA-256.')
        normalized['sha256'] = sha256.lower()
    else:
        url = urlsplit(normalized['url'])
        if url.scheme not in {'http', 'https'} or not url.hostname:
            raise ValueError('Selected URL must use HTTP or HTTPS.')
    return normalized


def alert_objects(alert: dict, platform: str | None = None) -> list[dict]:
    result = []
    for evidence in alert.get('evidence') or []:
        if not isinstance(evidence, dict):
            continue
        kind = evidence.get('entityType')
        candidate = {'type': kind, 'machineId': alert.get('machineId')}
        if kind == 'File':
            candidate.update({k: evidence.get(k) for k in ('filePath', 'fileName', 'sha256')})
        elif kind == 'Url':
            candidate['url'] = evidence.get('url')
        else:
            continue
        try:
            normalized = validate_selection([candidate], platform)[0]
        except ValueError:
            continue
        if normalized not in result:
            result.append(normalized)
    return sorted(result, key=identity)


def resolve_selection(defender, alert_id, platform, source, selected):
    try:
        alert = defender.get_alert(alert_id)
    except MDEError as error:
        if error.status_code in {404, 410}:
            raise SelectionRejected('The selected alert is no longer available.') from error
        raise
    if alert.get('id') != alert_id or alert.get('detectionSource') != source:
        raise SelectionRejected('Selected alert identity/source changed.')
    if alert.get('status') not in {'New', 'InProgress'}:
        raise SelectionRejected(
            'Alert is no longer active (New/InProgress); no new evidence will be collected.'
        )
    available = alert_objects(alert, platform)
    selected = validate_selection(selected, platform)
    if any(item not in available for item in selected):
        raise SelectionRejected(
            'Selected evidence is no longer present or its metadata/hash changed. '
            'Run ANYRUN LIST again.'
        )
    evidence = {'filepaths': [], 'filenames': [], 'urls': []}
    hashes = {}
    for item in selected:
        if item['type'] == 'Url':
            evidence['urls'].append(item['url'])
        else:
            path = generate_filepath(item['filePath'], item['fileName'], platform)
            if path in hashes and hashes[path] != item['sha256']:
                raise SelectionRejected('Conflicting hashes for the same selected path.')
            hashes[path] = item['sha256']
            evidence['filepaths'].append(path)
            evidence['filenames'].append(item['fileName'])
    return alert['machineId'], evidence, hashes


def verify_file_hash(content: bytes, expected: str | None) -> None:
    if expected and hashlib.sha256(content).hexdigest() != expected:
        raise SelectionRejected(
            'Collected file SHA-256 differs from the selected evidence; submission stopped.'
        )
