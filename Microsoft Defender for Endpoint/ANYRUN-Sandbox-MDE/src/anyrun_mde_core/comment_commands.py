"""Parse analyst commands and derive stable command and job identifiers."""

import hashlib
import json
import re
from datetime import UTC, datetime
from uuid import NAMESPACE_URL, uuid5

from .evidence_targets import parse_target
from .selection import MAX_SELECTION

MAX_COMMAND_LENGTH = 1024


def parse_time(value: str) -> datetime:
    result = datetime.fromisoformat(value)
    if result.tzinfo is None:
        raise ValueError('Timestamp must include a timezone.')
    return result.astimezone(UTC)


def normalize_comment(raw: dict) -> dict:
    values = {
        'text': raw.get('comment') or '',
        'author': raw.get('createdBy') or raw.get('createdByDisplayName') or '',
        'time': raw.get('createdTime') or raw.get('createTime') or raw.get('createdDateTime') or '',
    }
    return {key: value if isinstance(value, str) else '' for key, value in values.items()}


def author_allowed(author: str, authors) -> bool:
    """A standalone '*' permits every identified author; other entries are exact."""
    allowed = {value.casefold() for value in authors}
    return bool(author.strip()) and ('*' in allowed or author.casefold() in allowed)


def command_id(tenant: str, api: str, alert_id: str, comment: dict) -> str:
    payload = [tenant, api, alert_id, comment['author'], comment['time'], comment['text']]
    return hashlib.sha256(json.dumps(payload, ensure_ascii=False).encode()).hexdigest()


def job_id(command_key: str) -> str:
    return str(uuid5(NAMESPACE_URL, 'anyrun-mde-comment:' + command_key))


def parse_command(text: str):
    if not isinstance(text, str) or not re.match(r'^ANYRUN(?:\s|$)', text.strip(), re.IGNORECASE):
        return None
    if len(text) > MAX_COMMAND_LENGTH:
        raise ValueError('Command is too long.')
    tokens = text.strip().upper().split()
    if tokens == ['ANYRUN', 'LIST']:
        return {'action': 'list'}
    keys = tokens[1:]
    if keys and all(re.fullmatch(r'[FU][1-9][0-9]*', key) for key in keys):
        if len(keys) > MAX_SELECTION or len(set(keys)) != len(keys):
            raise ValueError(f'Select 1 to {MAX_SELECTION} unique keys, for example ANYRUN F1 U1.')
        return {'action': 'select', 'keys': keys}
    if tokens[:2] == ['ANYRUN', 'PROBE']:
        return None  # Read-only visibility marker, never a submission.
    value = text.strip()[len('ANYRUN') :].strip()
    if not value or tokens[1] in {'LIST', 'SUBMIT'} or re.fullmatch(r'[FU][0-9]+', tokens[1]):
        raise ValueError(
            'Commands: ANYRUN <URL / full path / unique file name / '
            'SHA-256>; ANYRUN LIST; ANYRUN F1 U1.'
        )
    return {'action': 'target', 'target': parse_target(value)}
