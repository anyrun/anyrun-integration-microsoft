"""Poll active MDE alerts for analyst commands."""

import json
import logging
import os

import azure.functions as func

from anyrun_mde_core.comment_runtime import run_once
from anyrun_mde_core.launch_mode import comments_enabled
from anyrun_mde_core.utils import sanitize_error_text


def main(req: func.HttpRequest) -> func.HttpResponse:
    try:
        if not comments_enabled() or os.environ.get('ANYRUN_COMMENT_ENABLED') != 'true':
            result = {'mode': 'disabled', 'pending_jobs': []}
        else:
            result = run_once()
        return func.HttpResponse(json.dumps(result), status_code=200, mimetype='application/json')
    except Exception as error:
        logging.error('Comment discovery failed: %s', sanitize_error_text(error))
        return func.HttpResponse(
            json.dumps({'message': 'Comment discovery failed; inspect Function logs.'}),
            status_code=503,
            mimetype='application/json',
        )
