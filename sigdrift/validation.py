"""Bound local inputs and validate the normalized audit profile."""

import json
import os
import stat

from .engine import DERIVED, FIELD, ascii_text, pairs


def read_file(path, limit, *, private=False):
    flags = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
    if private:
        flags |= getattr(os, 'O_NOFOLLOW', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError('Expected a bounded regular file')
        if private and os.name == 'posix' and info.st_mode & 0o077:
            raise PermissionError('Key must be private')
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError('Input too large')
    return data


def read_key(path):
    key = read_file(path, 4096, private=True)
    if len(key) < 32:
        raise ValueError('Short HMAC key')
    return key


def write_private(path, data):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0)
    with os.fdopen(os.open(path, flags, 0o600), 'wb') as stream:
        stream.write(data)


def unique_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError('Duplicate JSON property')
        result[name] = value
    return result


def invalid_number(_):
    raise ValueError('Expected an integer')


def load_object(path, limit):
    text = read_file(path, limit).decode('utf-8')
    quoted = escaped = False
    depth = tokens = 0
    for char in text:
        if escaped:
            escaped = False
        elif quoted and char == '\\':
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif not quoted:
            if char in '[{':
                depth += 1
                tokens += 1
            elif char in ']}':
                depth -= 1
            elif char == ',':
                tokens += 1
            if depth > 24 or tokens > 50000:
                raise ValueError('JSON complexity limit exceeded')
    obj = json.loads(text, object_pairs_hook=unique_object, parse_constant=invalid_number,
                     parse_float=invalid_number,
                     parse_int=lambda s: int(s) if len(s) <= 16 else invalid_number(s))
    if not isinstance(obj, dict):
        raise ValueError('Expected object')
    return obj


def component(name):
    if not isinstance(name, str) or len(name) > 128 or name in ('signature', 'signature-input'):
        raise ValueError('Invalid component')
    if name not in DERIVED and not FIELD.fullmatch(name):
        raise ValueError('Invalid component')
    return name


def validate_policy(policy):
    fields = {'required_components', 'expected_keyid', 'require_body_digest',
              'evaluation_time', 'max_age_seconds', 'seen_nonces'}
    if not isinstance(policy, dict) or policy.keys() - fields:
        raise ValueError('Invalid policy')
    required = policy.get('required_components', [])
    if not isinstance(required, list) or len(required) > 256 or len(set(map(component, required))) != len(required):
        raise ValueError('Invalid coverage policy')
    if type(policy.get('require_body_digest', False)) is not bool:
        raise ValueError('Invalid digest policy')
    for field in ('evaluation_time', 'max_age_seconds'):
        if field in policy and (type(policy[field]) is not int or not 0 <= policy[field] <= 999999999999999):
            raise ValueError('Invalid time policy')
    if 'expected_keyid' in policy and not ascii_text(policy['expected_keyid']):
        raise ValueError('Invalid key identifier')
    history = policy.get('seen_nonces', [])
    if not isinstance(history, list) or any(not ascii_text(item) for item in history):
        raise ValueError('Invalid nonce history')


def load_case(path):
    case = load_object(path, 4 * 1024 * 1024)
    if type(case.get('schema_version')) is not int or case['schema_version'] != 1:
        raise ValueError('Expected schema_version 1')
    app = case.get('application', {})
    if not isinstance(app, dict) or len(app) > 256:
        raise ValueError('Invalid observations')
    for name, value in app.items():
        component(name)
        ascii_text(value)
    return case


def check_wire_shape(case):
    """Bound work for both verifiers without using one's verdict to gate the other."""
    request = case['request']
    signature = case['signature']
    if not isinstance(request['derived'], dict):
        raise ValueError('Expected derived component map')
    for name, value in pairs(request['headers'], 256):
        if not isinstance(name, str) or len(name) > 128 or not isinstance(value, str) or len(value) > 16384:
            raise ValueError('Invalid header')
        ascii_text(name)
    components = signature['components']
    if not isinstance(components, list) or not 1 <= len(components) <= 256:
        raise ValueError('Invalid component list')
    for name in components:
        component(name)
    for name, _ in pairs(signature['parameters'], 6):
        if not isinstance(name, str):
            raise ValueError('Invalid parameter name')
    if not isinstance(signature['value_b64'], str):
        raise ValueError('Expected signature string')
