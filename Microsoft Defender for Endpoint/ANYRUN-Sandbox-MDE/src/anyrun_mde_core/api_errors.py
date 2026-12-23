"""Classify Sandbox and MDE failures for retry and recovery."""


class SandboxAPIError(RuntimeError):
    def __init__(self, status_code: int, description: str):
        self.status_code = status_code
        super().__init__(f'ANY.RUN HTTP {status_code}: {description}')


class SandboxTransportError(RuntimeError):
    """The request outcome is unknown (including a possibly accepted POST)."""


class SubmissionRejected(RuntimeError):
    """A confirmed permanent rejection; no ambiguous paid task to recover."""


class MDEError(RuntimeError):
    def __init__(self, status: int, code: str = ''):
        self.status_code = status
        super().__init__(f'Microsoft API HTTP {status} ({code[:100]}).')


class RequestBudgetExceeded(RuntimeError):
    pass


class RequestDeferred(RuntimeError):
    def __init__(self, retry_at):
        self.retry_at = retry_at
        super().__init__('Microsoft requested a cooldown until ' + retry_at)
