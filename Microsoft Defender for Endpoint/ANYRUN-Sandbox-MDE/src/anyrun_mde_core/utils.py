import ntpath
import os
import posixpath
import re
from collections.abc import Iterable
from urllib.parse import urlsplit, urlunsplit

ABSOLUTE_URL_PATTERN = re.compile(r'https?://[^\s<>"\']+', re.IGNORECASE)
BARE_QUERY_PATTERN = re.compile(
    r'\?(?=[A-Za-z0-9_.~%-]+=)[^\s<>"\']+',
    re.IGNORECASE,
)
SECRET_ASSIGNMENT_PATTERN = re.compile(
    r'(?i)(["\']?(?:accountkey|sharedaccesssignature|password|clientsecret|'
    r'client_secret|api[_-]?key|access_token|refresh_token|sig|skoid|sktid)["\']?'
    r'\s*[:=]\s*["\']?)[^"\'\s,;}]+'
)
AUTHORIZATION_PATTERN = re.compile(r'(?i)\bauthorization\s*[:=]\s*(?:bearer\s+)?[^\s,;}\]]+')
BEARER_PATTERN = re.compile(r'(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+')


def get_env_variable(name: str, default: str | None = None) -> str:
    if not (variable := os.environ.get(name)):
        if default is not None:
            return default
        raise ValueError(f'Environment variable {name} is not set.')
    return variable


def get_anyrun_base_domain() -> str:
    """Use the bare domain expected by the ANY.RUN SDK."""
    domain = os.environ.get('ANYRUN_BASE_DOMAIN', 'any.run').strip().lower()
    if not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}', domain):
        raise ValueError('ANYRUN_BASE_DOMAIN must be a bare domain such as any.run.')
    return domain


def get_task_url(task_uuid: str) -> str:
    return f'https://app.{get_anyrun_base_domain()}/tasks/{task_uuid}'


def sanitize_error_text(value: object, limit: int = 500) -> str:
    """Remove credentials and URL query data before externalizing an error."""
    text = ' '.join(str(value).split())
    text = ABSOLUTE_URL_PATTERN.sub(_redact_absolute_url, text)
    # requests can report only a relative request target ("with url: /...?sig=").
    text = BARE_QUERY_PATTERN.sub('?[REDACTED]', text)
    text = SECRET_ASSIGNMENT_PATTERN.sub(r'\1[REDACTED]', text)
    text = AUTHORIZATION_PATTERN.sub('authorization=[REDACTED]', text)
    text = BEARER_PATTERN.sub('Bearer [REDACTED]', text)
    return text[:limit] or 'unspecified error'


def _redact_absolute_url(match: re.Match[str]) -> str:
    raw_url = match.group(0)
    suffix = ''
    while raw_url and raw_url[-1] in '.,;)]}':
        suffix = raw_url[-1] + suffix
        raw_url = raw_url[:-1]
    parsed = urlsplit(raw_url)
    query = '[REDACTED]' if parsed.query else ''
    return (
        urlunsplit((parsed.scheme, parsed.netloc.rsplit('@', 1)[-1], parsed.path, query, ''))
        + suffix
    )


def prepare_url_analysis_options(analysis_options: dict) -> dict:
    analysis_options.pop('obj_ext_startfolder', None)
    analysis_options.pop('obj_ext_cmd', None)
    analysis_options.pop('obj_ext_extension', None)
    analysis_options.pop('run_as_root', None)
    analysis_options.pop('obj_force_elevation', None)

    return analysis_options


def valid_file_name(name: object, platform: str | None) -> bool:
    """Check a basename, never the directory containing a Windows drive letter."""
    if not isinstance(name, str) or not name.strip() or any(c in name for c in '/\\\r\n\x00'):
        return False
    # The registry and saved requests are also parsed before the OS is known.
    return ':' not in name or platform in {None, 'linux'}


def generate_filepath(directory: str, filename: str, machine_os_platform: str) -> str:
    paths = ntpath if machine_os_platform == 'windows' else posixpath
    return paths.join(directory, filename)


def display_url(url: str) -> str:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return '[invalid URL]'
    return urlunsplit((parsed.scheme, parsed.netloc.rsplit('@', 1)[-1], parsed.path, '', ''))


def generate_task_uuid_comment(evidence: str, task_uuid: str) -> str:
    return (
        f'ANY.RUN Sandbox Analysis Started\n\n'
        f'Evidence:\n{evidence}\n\n'
        f'Link to interactive task:\n{get_task_url(task_uuid)}'
    )


def generate_analysis_summary_comment(
    evidence: str,
    analysis_verdict: str,
    score: int,
    task_url: str,
    indicators_imported: bool = True,
    *,
    tags: list[str] | None = None,
) -> str:
    tags_block = '\n\nTags:\n' + ', '.join(tags) if tags else ''
    indicators_note = (
        'The indicators with Suspicious and Malicious severity can be found on the following path: '
        'System/Settings/Endpoints/Rules/Indicators'
        if indicators_imported
        else 'Indicator import into Microsoft Defender is disabled for this connector; '
        'the indicators are listed only in the alert comments and the ANY.RUN report.'
    )
    return (
        f'ANY.RUN analysis of Evidence results:\n\n'
        f'Evidence:\n{evidence}'
        f'\n\nVerdict:\n{analysis_verdict}'
        f'\n\nThreat score:\n{score}'
        f'{tags_block}'
        f'\n\nLink to interactive report:\n{task_url}'
        f'\n\n{indicators_note}'
    )


def generate_ioc_comment(indicators: Iterable[dict] | None) -> str:
    rows = 'Detected IOCs:'

    if not indicators:
        return rows + 'No indicators found'

    for indicator in indicators:
        value = indicator.get('ioc')
        if isinstance(value, str) and value.lower().startswith(('http://', 'https://')):
            value = display_url(value)
        rows += (
            f'\n\nType: {indicator.get("type").upper()}'
            f'\nThreat level: {convert_reputation(indicator.get("reputation"))}'
            f'\nIOC:\n{value}'
        )
    return rows


def convert_reputation(reputation: int) -> str:
    return {0: 'No info', 1: 'Suspicious', 2: 'Malicious'}.get(reputation)


def clear_indicators(indicators: list[dict] | None) -> list[dict]:
    return [indicator for indicator in (indicators or []) if indicator.get('reputation') in (1, 2)]
