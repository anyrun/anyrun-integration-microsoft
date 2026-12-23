"""Validate Windows and Linux profiles supplied by the comment workflow."""

import copy

MIN_TIMEOUT = 10
MAX_TIMEOUT = 660


def validate_profiles(value):
    if not isinstance(value, dict):
        raise ValueError('Comment Analysis profiles must be an object.')
    result = copy.deepcopy(value)
    for platform in ('windows', 'linux'):
        options = result.get(platform)
        if not isinstance(options, dict) or not options:
            raise ValueError(f'Missing {platform} analysis profile.')
        if options.get('opt_privacy_type') not in {'bylink', 'owner', 'byteam', 'public'}:
            raise ValueError(
                f'Invalid {platform} opt_privacy_type. Use bylink, owner, '
                'byteam or public; private is not an API value.'
            )
        timeout = options.get('opt_timeout', 240)
        if type(timeout) is not int or not MIN_TIMEOUT <= timeout <= MAX_TIMEOUT:
            raise ValueError(
                f'Invalid {platform} opt_timeout; '
                f'expected an integer from {MIN_TIMEOUT} to {MAX_TIMEOUT}.'
            )
        options.pop('user_tags', None)
    return result
