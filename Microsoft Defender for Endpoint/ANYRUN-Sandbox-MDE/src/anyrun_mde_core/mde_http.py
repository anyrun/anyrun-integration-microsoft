"""Microsoft Defender authentication, deadlines and bounded HTTP retries."""

import math
import time
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from http import HTTPStatus
from urllib.parse import quote

import requests
from anyrun import RunTimeException
from requests_toolbelt.multipart.encoder import MultipartEncoder

from .api_errors import RequestBudgetExceeded, RequestDeferred
from .config import Config
from .timestamps import stamp
from .utils import get_env_variable, sanitize_error_text

MAX_ATTEMPTS = 3
MAX_THROTTLE_WAIT_SECONDS = 120


def retry_at(value, *, now=None):
    now = now or datetime.now(UTC)
    try:
        seconds = int(value)
        moment = now + timedelta(seconds=max(1, seconds))
    except (ValueError, TypeError, OverflowError):
        try:
            moment = parsedate_to_datetime(value).astimezone(UTC)
            moment = max(moment, now + timedelta(seconds=1))
        except (ValueError, TypeError, OverflowError, AttributeError):
            moment = now + timedelta(seconds=60)
    return stamp(moment)


def retry_seconds(timestamp):
    remaining = datetime.fromisoformat(timestamp) - datetime.now(UTC)
    return max(1, math.ceil(remaining.total_seconds()))


class MdeHttp:
    def __init__(self, *, session=None, request_budget=None, deadline_monotonic=None):
        self.session = session or requests.Session()
        self.request_budget = request_budget
        self.request_count = 0
        self.deadline = deadline_monotonic
        self._token = None
        self._expires = 0

    @property
    def tenant(self):
        tenant = get_env_variable('AzureTenantID').strip()
        if not tenant:
            raise ValueError('Set AzureTenantID.')
        return tenant

    def _timeout(self):
        remaining = self.deadline - time.monotonic() if self.deadline is not None else None
        if remaining is not None and remaining <= 0:
            if self.request_budget is not None:
                raise RequestBudgetExceeded('MDE request deadline reached.')
            raise RunTimeException('ANY.RUN analysis exceeded the 90-minute job time budget.')
        connect, read = (5, 30) if self.request_budget is not None else (10, 60)
        if remaining is None:
            return connect, read
        return min(connect, remaining), min(read, remaining)

    def _authenticate(self):
        timeout = self._timeout()
        url = f'https://login.microsoftonline.com/{quote(self.tenant, safe="")}/oauth2/token'
        data = {
            'resource': Config.DEFENDER_OAUTH_RESOURCE,
            'client_id': get_env_variable('AzureClientID'),
            'client_secret': get_env_variable('AzureClientSecret'),
            'grant_type': 'client_credentials',
        }
        try:
            response = self.session.post(url, data=data, timeout=timeout, allow_redirects=False)
        except (requests.RequestException, OSError) as error:
            raise RuntimeError('Microsoft token request failed.') from error
        if response.status_code >= HTTPStatus.MULTIPLE_CHOICES:
            if until := self._cooldown(response):
                raise RequestDeferred(until)
            raise RuntimeError(f'Microsoft token request failed with HTTP {response.status_code}.')
        try:
            token = response.json()
            value = token['access_token']
            if not isinstance(value, str) or not value.strip():
                raise ValueError('Missing token')
        except (KeyError, ValueError, TypeError) as error:
            raise RuntimeError('Microsoft token request failed: invalid response.') from error
        try:
            lifetime = int(token.get('expires_in', 3600))
        except (TypeError, ValueError, OverflowError):
            lifetime = 3600
        self._token = value
        self._expires = time.monotonic() + max(0, lifetime - 120)

    @staticmethod
    def _cooldown(response):
        if response.status_code == HTTPStatus.TOO_MANY_REQUESTS or (
            response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
            and response.headers.get('Retry-After')
        ):
            return retry_at(response.headers.get('Retry-After'))
        return None

    def _check_budget(self):
        if self.request_budget is not None and self.request_count >= self.request_budget:
            raise RequestBudgetExceeded('MDE request budget reached.')

    def _send(self, method, url, data):
        self._check_budget()
        if not self._token or time.monotonic() >= self._expires:
            self._authenticate()
        timeout = self._timeout()
        self.request_count += 1
        headers = {
            'Authorization': f'Bearer {self._token}',
            'Content-Type': data.content_type
            if isinstance(data, MultipartEncoder)
            else 'application/json',
        }
        try:
            return self.session.request(
                method,
                url,
                headers=headers,
                data=data,
                timeout=timeout,
                allow_redirects=False,
            )
        except (requests.RequestException, OSError) as error:
            raise RunTimeException(
                sanitize_error_text(f'Network request failed: {error}.')
            ) from error

    def _retry_read(self, response, attempt):
        if until := self._cooldown(response):
            # Only a running worker can wait. Polls persist the cooldown across invocations.
            delay = retry_seconds(until)
            if (
                self.request_budget is not None
                or self.deadline is None
                or attempt == MAX_ATTEMPTS - 1
                or delay > MAX_THROTTLE_WAIT_SECONDS
                or time.monotonic() + delay >= self.deadline
            ):
                raise RequestDeferred(until)
        else:
            if response.status_code not in {500, 502, 503, 504} or attempt == MAX_ATTEMPTS - 1:
                return False
            delay = 2**attempt
        self._check_budget()
        if self.deadline is not None and time.monotonic() + delay >= self.deadline:
            if self.request_budget is not None:
                raise RequestBudgetExceeded('MDE request deadline reached.')
            return False
        time.sleep(delay)
        return True

    def request(self, method, url, data=None, *, retry_data_factory=None, handle_throttle=True):
        if not url.startswith(Config.DEFENDER_API_BASE_URL + '/api/'):
            raise ValueError('Expected an MDE API URL.')
        refreshed = False
        for attempt in range(MAX_ATTEMPTS):
            response = self._send(method, url, data)
            if response.status_code == HTTPStatus.UNAUTHORIZED:
                self._token = None
                if refreshed or attempt == MAX_ATTEMPTS - 1:
                    return response
                refreshed = True
                self._check_budget()
                if retry_data_factory:
                    data = retry_data_factory()
                continue
            if method == 'GET':
                if self._retry_read(response, attempt):
                    continue
            elif handle_throttle and (until := self._cooldown(response)):
                raise RequestDeferred(until)
            break
        return response

    def download(self, url):
        # A temporary download URL must never inherit the MDE session or its bearer token.
        try:
            return requests.get(url, timeout=self._timeout())
        except (requests.RequestException, OSError) as error:
            raise RunTimeException('Live Response download failed.') from error
