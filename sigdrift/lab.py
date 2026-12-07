import base64
import copy
import hashlib
import hmac

from .engine import build_base

LAB_KEY = hashlib.sha256(b'SigDrift public laboratory key v1').digest()
RFC_KEY = base64.b64decode('uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==')

def b64(data):
    return base64.b64encode(data).decode('ascii')

def examples():
    body = b'{"message":"hello"}'
    digest = 'sha-256=:' + b64(hashlib.sha256(body).digest()) + ':'
    request = {'derived': {'@method': 'POST', '@authority': 'lab.example', '@path': '/messages', '@query': '?'}, 'headers': [['Content-Type', 'application/json'], ['Content-Digest', digest], ['X-Lab-Mode', 'preview']], 'body_b64': b64(body)}
    required = ['@method', '@authority', '@path', '@query', 'content-type', 'content-digest', 'x-lab-mode']
    base = {'schema_version': 1, 'id': 'complete-coverage', 'request': request, 'signature': {'components': required.copy(), 'parameters': [['created', 1700000000], ['keyid', 'sigdrift-lab'], ['alg', 'hmac-sha256']], 'value_b64': ''}, 'policy': {'required_components': required.copy(), 'expected_keyid': 'sigdrift-lab', 'require_body_digest': True, 'evaluation_time': 1700000030, 'max_age_seconds': 300}, 'application': {'@method': 'POST', '@authority': 'lab.example', '@path': '/messages', '@query': '?', 'content-type': 'application/json', 'content-digest': digest, 'x-lab-mode': 'preview'}}
    cases = []
    for name in ['complete-coverage', 'incomplete-coverage', 'observation-difference', 'invalid-signature', 'missing-observation']:
        case = copy.deepcopy(base)
        case['id'] = name
        if name == 'incomplete-coverage':
            case['signature']['components'].remove('x-lab-mode')
        if name == 'observation-difference':
            case['application']['x-lab-mode'] = 'display'
        if name == 'missing-observation':
            del case['application']['x-lab-mode']
        case['signature']['value_b64'] = b64(hmac.digest(LAB_KEY, build_base(case), 'sha256'))
        if name == 'invalid-signature':
            case['signature']['value_b64'] = b64(bytes(32))
        cases.append(case)
    return cases

def rfc_example():
    return {'schema_version': 1, 'id': 'rfc9421-b25', 'request': {'derived': {'@authority': 'example.com'}, 'headers': [['Date', 'Tue, 20 Apr 2021 02:07:55 GMT'], ['Content-Type', 'application/json']]}, 'signature': {'components': ['date', '@authority', 'content-type'], 'parameters': [['created', 1618884473], ['keyid', 'test-shared-secret']], 'value_b64': 'pxcQw6G3AjtMBQjwo8XzkZf/bws5LelbaMk5rGIGtE8='}, 'policy': {'required_components': ['date', '@authority', 'content-type'], 'expected_keyid': 'test-shared-secret'}, 'application': {'date': 'Tue, 20 Apr 2021 02:07:55 GMT', '@authority': 'example.com', 'content-type': 'application/json'}}
