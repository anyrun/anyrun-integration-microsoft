import logging
from contextlib import contextmanager, suppress

from azure.core.exceptions import ResourceExistsError


@contextmanager
def blob_lease(blob):
    """Acquire one lock. The caller controls renewal during long operations."""
    with suppress(ResourceExistsError):
        blob.upload_blob(b'', overwrite=False)
    lease = blob.acquire_lease(lease_duration=60)
    try:
        yield lease
    finally:
        try:
            lease.release()
        except Exception as error:
            # Release errors must not mask a failed operation. The lease expires on its own.
            logging.warning('Could not release blob lease (%s).', type(error).__name__)
