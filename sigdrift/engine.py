import base64
import hashlib
import hmac
import re

FIELD = re.compile(r"[a-z0-9!#$%&'*+.^_`|~-]+\Z")
DERIVED = {'@method', '@authority', '@scheme', '@path', '@query', '@target-uri', '@request-target'}
INTEGER_PARAMS = {'created', 'expires'}
STRING_PARAMS = {'keyid', 'alg', 'nonce', 'tag'}

def ascii_text(value):
    if not isinstance(value, str) or any(ord(c) < 32 or ord(c) > 126 for c in value):
        raise ValueError('Expected printable ASCII text')
    return value

def quoted(value):
    return '"' + ascii_text(value).replace('\\', '\\\\').replace('"', '\\"') + '"'

def decode64(value):
    if not isinstance(value, str):
        raise ValueError('Expected base64 string')
    decoded = base64.b64decode(value, validate=True)
    if base64.b64encode(decoded).decode() != value:
        raise ValueError('Noncanonical base64')
    return decoded

def pairs(items, limit):
    if not isinstance(items, list) or len(items) > limit:
        raise ValueError('Expected bounded pair list')
    for pair in items:
        if not isinstance(pair, list) or len(pair) != 2:
            raise ValueError('Expected two-element array')
        yield pair


def component_values(request):
    values = {}
    for name, value in request['derived'].items():
        if name not in DERIVED:
            raise ValueError('Unsupported derived component: ' + name)
        values[name] = ascii_text(value)
    headers = {}
    for name, value in pairs(request['headers'], 256):
        name = ascii_text(name).lower()
        if len(name) > 128 or not FIELD.fullmatch(name):
            raise ValueError('Invalid header name')
        if not isinstance(value, str) or len(value) > 16384:
            raise ValueError('Invalid header value')
        value = value.strip(' \t')
        headers.setdefault(name, []).append(ascii_text(value))
    values.update({name: ', '.join(items) for name, items in headers.items()})
    return values

def build_base(case):
    values = component_values(case['request'])
    sig = case['signature']
    components = sig['components']
    if (not isinstance(components, list) or not 1 <= len(components) <= 256
            or not all(isinstance(c, str) for c in components)
            or len(set(components)) != len(components)):
        raise ValueError('Invalid or duplicate components')
    lines = []
    for name in components:
        if name not in values or name in {'signature', 'signature-input'}:
            raise ValueError('Unavailable or unsupported component: ' + str(name))
        lines.append(quoted(name) + ': ' + values[name])
    params = '(' + ' '.join(quoted(name) for name in components) + ')'
    seen = set()
    for name, value in pairs(sig['parameters'], 6):
        if name in seen:
            raise ValueError('Duplicate signature parameter')
        seen.add(name)
        if name in INTEGER_PARAMS:
            if type(value) is not int or not 0 <= value <= 999999999999999:
                raise ValueError('Invalid integer parameter')
            encoded = str(value)
        elif name in STRING_PARAMS:
            if name == 'alg' and value != 'hmac-sha256':
                raise ValueError('Unsupported signature algorithm')
            encoded = quoted(value)
        else:
            raise ValueError('Unsupported signature parameter: ' + str(name))
        params += ';' + name + '=' + encoded
    lines.append('"@signature-params": ' + params)
    return '\n'.join(lines).encode('ascii')

def verify(case, key):
    if not isinstance(key, bytes) or not 32 <= len(key) <= 4096:
        raise ValueError('Invalid HMAC key length')
    base = build_base(case)
    signature = decode64(case['signature']['value_b64'])
    valid = hmac.compare_digest(hmac.digest(key, base, 'sha256'), signature)
    return {'valid': valid, 'base_sha256': hashlib.sha256(base).hexdigest()}

def digest_status(request, values):
    if 'body_b64' not in request:
        return 'not_observed'
    body = decode64(request['body_b64'])
    digest = values.get('content-digest')
    if digest is None:
        return 'missing' if body else 'not_required_for_empty_body'
    if ',' in digest or ';' in digest:
        return 'unsupported'
    match = re.fullmatch(r'([a-z*][a-z0-9_.*-]*)=:([^:]*):', digest)
    if not match:
        return 'malformed'
    if match[1] not in ('sha-256', 'sha-512'):
        return 'unsupported'
    expected = hashlib.new(match[1].replace('-', ''), body).digest()
    try:
        supplied = decode64(match[2])
    except ValueError:
        return 'malformed'
    if len(supplied) != len(expected):
        return 'malformed'
    return 'valid' if hmac.compare_digest(expected, supplied) else 'invalid'
