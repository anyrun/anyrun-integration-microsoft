"""Shared Defender comment formatting with replay reconciliation for manual requests."""

import base64
import hashlib

from .api_errors import MDEError
from .comment_commands import normalize_comment
from .utils import display_url


def compact_marker(identity: str) -> str:
    # 128 bits, rather than a collision-prone short job ID. Full IDs remain in storage.
    token = (
        base64.urlsafe_b64encode(hashlib.sha256(identity.encode()).digest()[:16])
        .decode()
        .rstrip('=')
    )
    return f'[AR:{token}]'


def short_label(value: str, limit: int = 100) -> str:
    value = ' '.join(str(value).split())
    if value.lower().startswith(('http://', 'https://')):
        value = display_url(value)
    else:
        value = value.replace('\\', '/').rsplit('/', 1)[-1]
    return value if len(value) <= limit else value[: limit - 1] + '…'


def find_comment(alert, marker):
    if not isinstance(alert, dict):
        return None
    for raw in alert.get('comments') or []:
        if isinstance(raw, dict):
            comment = normalize_comment(raw)
            if marker in comment['text']:
                return comment
    return None


def post_once(
    client, alert_id, text, identity, *, before_post=None, current=None, allow_missing=False
):
    """Return the reply, an empty receipt for PATCH, or None for a missing alert."""
    marker = compact_marker(identity)
    try:
        if current is None:
            current = client.get_alert(alert_id)
        existing = find_comment(current, marker)
        if existing is not None:
            return existing
        if before_post:
            before_post()
        response = client.add_comment(alert_id, text + '\n\n' + marker, checked=True)
        return find_comment(response, marker) or {}
    except MDEError as error:
        if allow_missing and error.status_code in {404, 410}:
            return None
        raise
