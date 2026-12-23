from datetime import UTC, datetime


def stamp(moment: datetime) -> str:
    """Serialize an aware timestamp for MDE filters and stored checkpoints."""
    if moment.utcoffset() is None:
        raise ValueError('Timestamp must include a timezone.')
    return moment.astimezone(UTC).isoformat().replace('+00:00', 'Z')


def utc_now() -> str:
    return stamp(datetime.now(UTC))
