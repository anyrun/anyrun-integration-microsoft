import json
import logging
import os

import azure.functions as func

from anyrun_mde_core.api_errors import RequestDeferred
from anyrun_mde_core.launch_mode import comments_enabled
from anyrun_mde_core.mde_http import retry_seconds
from anyrun_mde_core.utils import sanitize_error_text
from anyrun_mde_core.workflow_bridge import dispatch


def main(req: func.HttpRequest) -> func.HttpResponse:
    try:
        if not comments_enabled() or os.environ.get('ANYRUN_COMMENT_ENABLED') != 'true':
            return response(403, {'message': 'Comment launch is disabled.'})
        body = req.get_json()
        if not isinstance(body, dict) or set(body) - {'job_id', 'profiles', 'workflow_run'}:
            raise ValueError(
                'Use a saved job_id, profiles and workflow_run; arbitrary evidence is not accepted.'
            )
        result = dispatch(body.get('job_id'), body.get('profiles'), body.get('workflow_run'))
        # A 200 response lets the discovery Logic App continue immediately.
        # The child Logic App tracks the job independently after its Response.
        return response(200, result)
    except RequestDeferred as error:
        return response(
            503,
            {'message': 'Microsoft requested a pause before dispatch.'},
            headers={'Retry-After': str(retry_seconds(error.retry_at))},
        )
    except ValueError as error:
        return response(400, {'message': sanitize_error_text(error)})
    except Exception as error:
        logging.error('Comment dispatch failed: %s', sanitize_error_text(error))
        return response(503, {'message': 'Comment dispatch failed; retry keeps the same job ID.'})


def response(code, body, *, headers=None):
    return func.HttpResponse(
        json.dumps(body), status_code=code, mimetype='application/json', headers=headers
    )
