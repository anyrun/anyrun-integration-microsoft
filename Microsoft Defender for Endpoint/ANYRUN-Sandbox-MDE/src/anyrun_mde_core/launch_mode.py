"""Launch-mode selection, enforced by the HTTP entry points."""

import os


def launch_mode():
    value = os.environ.get('ANYRUN_LAUNCH_MODE', 'Automatic')
    if value not in {'Automatic', 'Comment', 'Both'}:
        raise ValueError('ANYRUN_LAUNCH_MODE must be Automatic, Comment or Both.')
    return value


def automatic_enabled():
    return launch_mode() in {'Automatic', 'Both'}


def comments_enabled():
    return launch_mode() in {'Comment', 'Both'}
