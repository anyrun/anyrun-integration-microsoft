"""Resolve explicit user targets against current alert evidence only."""

import ntpath
import posixpath
import re
from urllib.parse import urlsplit

from .selection import alert_objects
from .utils import generate_filepath


class AmbiguousTarget(ValueError):
    def __init__(self, matches):
        super().__init__('More than one evidence object matches. Nothing was submitted.')
        self.matches = matches


def parse_target(value: str) -> dict:
    value = value.strip()
    if value[:1] in {'"', "'"}:
        if not value[1:-1] or value[-1] != value[0]:
            raise ValueError('Close the quote around the complete target.')
        value = value[1:-1]
    if not value or any(c in value for c in '\r\n\x00'):
        raise ValueError('Specify one URL, full file path, file name or SHA-256 per comment.')
    if re.match(r'^https?://', value, re.IGNORECASE):
        parsed = urlsplit(value)
        if not parsed.hostname or any(c.isspace() for c in value):
            raise ValueError('Specify a complete HTTP(S) URL from this alert evidence.')
        kind = 'url'
    elif re.fullmatch(r'[a-fA-F0-9]{64}', value):
        kind = 'sha256'
    elif re.match(r'^[a-zA-Z]:[\\/]', value) or value.startswith(('\\\\', '/')):
        kind = 'path'
    elif '/' in value or '\\' in value or ':' in value:
        raise ValueError('Use a full absolute file path, or a file name without a directory.')
    elif value.upper() in {'ALL', '*'} or '*' in value:
        raise ValueError('ALL and wildcards are not supported. Select a specific evidence object.')
    else:
        kind = 'name'
    return {'kind': kind, 'value': value}


def resolve_target(target, alert, platform):
    if platform not in {'windows', 'linux'}:
        raise ValueError('Unsupported device platform.')
    matches = [item for item in alert_objects(alert, platform) if _matches(item, target, platform)]
    if not matches:
        raise ValueError(
            'No matching File/Url evidence in this alert. Nothing was submitted. '
            'Add ANYRUN LIST to inspect available objects.'
        )
    if len(matches) > 1:
        raise AmbiguousTarget(matches)
    return matches


def _matches(item, target, platform):
    kind, value = target['kind'], target['value']
    if kind == 'url':
        return item['type'] == 'Url' and item['url'] == value
    if item['type'] != 'File':
        return False
    if kind == 'sha256':
        return bool(item['sha256']) and item['sha256'] == value.lower()
    if kind == 'name':
        name = item['fileName']
        return name.casefold() == value.casefold() if platform == 'windows' else name == value
    if kind == 'path':
        path = generate_filepath(item['filePath'], item['fileName'], platform)
        if platform == 'windows':
            return ntpath.normpath(path).casefold() == ntpath.normpath(value).casefold()
        return posixpath.normpath(path) == posixpath.normpath(value)
    raise ValueError('Unsupported target type.')
