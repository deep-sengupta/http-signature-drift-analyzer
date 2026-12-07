import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .engine import ascii_text, component_values, decode64, digest_status, verify
from .lab import LAB_KEY, RFC_KEY, examples, rfc_example

__version__ = '1.0'

def unique_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError('Duplicate JSON property: ' + name)
        result[name] = value
    return result

def load_case(path):
    with open(path, encoding='utf-8') as stream:
        case = json.load(stream, object_pairs_hook=unique_object)
    if not isinstance(case, dict) or type(case.get('schema_version')) is not int or case['schema_version'] != 1:
        raise ValueError('Expected schema_version 1')
    return case

def write_json(path, obj):
    path = Path(path)
    with path.open('x', encoding='utf-8') as stream:
        json.dump(obj, stream, indent=2, ensure_ascii=True)
        stream.write('\n')

class GoEngine:
    def __init__(self, directory):
        go = shutil.which('go')
        if not go:
            raise RuntimeError('Go is not installed; use --python-only for a single-engine audit')
        self.binary = Path(directory) / ('sigdrift-engine.exe' if os.name == 'nt' else 'sigdrift-engine')
        source = Path(__file__).with_name('go_engine.go')
        env = {**os.environ, 'GOPROXY': 'off', 'GOSUMDB': 'off', 'GOTOOLCHAIN': 'local', 'CGO_ENABLED': '0'}
        result = subprocess.run([go, 'build', '-o', str(self.binary), str(source)], capture_output=True, text=True, timeout=120, env=env)
        if result.returncode:
            raise RuntimeError('Go engine build failed: ' + result.stderr.strip())

    def verify(self, case, key):
        payload = {name: case[name] for name in ('request', 'signature')}
        payload['key_b64'] = base64.b64encode(key).decode('ascii')
        result = subprocess.run([str(self.binary)], input=json.dumps(payload), capture_output=True, text=True, timeout=10)
        if result.returncode:
            return {'error': result.stderr.strip() or 'Go engine failed'}
        return json.loads(result.stdout)

def checked_verify(case, key):
    try:
        return verify(case, key)
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        return {'error': str(exc)}

def audit(case, key, go):
    if not isinstance(case.get('id'), str):
        raise ValueError('Case id must be a string')
    py = checked_verify(case, key)
    other = go.verify(case, key) if go else None
    engines = {'python': py}
    findings = []
    def record(code, severity, detail, component=None):
        finding = {'code': code, 'severity': severity, 'detail': detail}
        if component is not None:
            finding['component'] = component
        findings.append(finding)
    if other is not None:
        engines['go'] = other
        if ('error' in py) != ('error' in other) or ('error' not in py and py != other):
            record('ENGINE_DISAGREEMENT', 'high', 'Independent engines disagree on verification or signature-base digest.')
    if 'error' in py or (other is not None and 'error' in other):
        record('UNSUPPORTED_OR_INVALID_INPUT', 'error', 'At least one engine could not evaluate the supported profile.')
        return {'id': case['id'], 'engines': engines, 'status': 'inconclusive', 'findings': findings}
    if not py['valid'] or (other is not None and not other['valid']):
        record('INVALID_SIGNATURE', 'high', 'At least one engine rejected the HMAC; semantic findings do not establish authenticated drift.')
        return {'id': case['id'], 'engines': engines, 'status': 'rejected', 'findings': findings}
    values = component_values(case['request'])
    covered = set(case['signature']['components'])
    policy = case.get('policy', {})
    required = policy.get('required_components', [])
    app = case.get('application', {})
    if not isinstance(required, list) or not isinstance(app, dict) or not all(isinstance(x, str) for x in required):
        raise ValueError('Invalid policy or application observation')
    if not required:
        record('NO_COVERAGE_POLICY', 'warning', 'No application-specific required components supplied.')
    for name in sorted(set(required)):
        ascii_text(name)
        if name not in covered:
            record('MISSING_REQUIRED_COVERAGE', 'high', 'Application policy requires this component to be signed.', name)
        if name not in app:
            record('OBSERVATION_MISSING', 'warning', 'No application-side observation was provided.', name)
    for name, observed in sorted(app.items()):
        ascii_text(name)
        ascii_text(observed)
        if name not in covered:
            if name not in required:
                record('OBSERVED_UNSIGNED_COMPONENT', 'warning', 'Application observes a component outside the signature coverage.', name)
        elif values.get(name) != observed:
            record('SEMANTIC_DIFFERENCE', 'high', 'Application observation differs from the signed canonical value.', name)
    digest = digest_status(case['request'], values)
    if digest == 'invalid':
        record('BODY_DIGEST_MISMATCH', 'high', 'The supplied content bytes do not match the declared digest.')
    if policy.get('require_body_digest', False):
        if 'content-digest' not in covered:
            record('BODY_DIGEST_NOT_SIGNED', 'high', 'Policy requires a signed content-digest field.')
        if digest != 'valid':
            record('BODY_DIGEST_NOT_VALIDATED', 'warning', 'Required body digest was not successfully validated.')
    params = dict(case['signature']['parameters'])
    if 'expected_keyid' in policy and params.get('keyid') != policy['expected_keyid']:
        record('KEY_ID_MISMATCH', 'high', 'Signature key identifier does not match the configured policy.')
    now = policy.get('evaluation_time')
    created = params.get('created')
    expires = params.get('expires')
    if created is not None and expires is not None and expires < created:
        record('INVALID_TIME_WINDOW', 'high', 'Expiration precedes creation.')
    if now is not None:
        if type(now) is not int or now < 0:
            raise ValueError('evaluation_time must be a nonnegative integer')
        if created is not None and created > now:
            record('FUTURE_SIGNATURE', 'high', 'Signature creation is after the evaluation time.')
        if expires is not None and expires <= now:
            record('EXPIRED_SIGNATURE', 'high', 'Signature expired at or before the evaluation time.')
        if 'max_age_seconds' in policy:
            age = policy['max_age_seconds']
            if type(age) is not int or age < 0:
                raise ValueError('max_age_seconds must be a nonnegative integer')
            if created is None or now - created > age:
                record('FRESHNESS_POLICY_FAILED', 'high', 'Creation time is absent or exceeds the configured maximum age.')
    elif 'max_age_seconds' in policy or created is not None or expires is not None:
        record('FRESHNESS_NOT_EVALUATED', 'warning', 'No explicit evaluation time supplied.')
    status = 'review' if findings else 'clear'
    return {'id': case['id'], 'engines': engines, 'status': status, 'covered_components': sorted(covered), 'body_digest': digest, 'findings': findings}

def emit(results, output, as_json):
    report = {'tool': 'SigDrift', 'version': __version__, 'profile': 'RFC 9421 HMAC-SHA256 normalized request subset', 'cases': results}
    if output:
        write_json(output, report)
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        for result in results:
            print(f"[{result['status'].upper()}] {result['id']}")
            for name, outcome in result['engines'].items():
                print(f"  {name}: {('error: ' + outcome['error']) if 'error' in outcome else ('valid' if outcome['valid'] else 'invalid')}")
            for item in result['findings']:
                target = ' (' + item['component'] + ')' if 'component' in item else ''
                print(f"  {item['severity'].upper()} {item['code']}{target}: {item['detail']}")
        print(f'Cases: {len(results)} | Findings: {sum(len(r["findings"]) for r in results)}')

def main(argv=None):
    parser = argparse.ArgumentParser(prog='sigdrift', description='Offline HTTP message-signature coverage and observation auditor')
    parser.add_argument('--version', action='version', version=__version__)
    sub = parser.add_subparsers(dest='command', required=True)
    lab = sub.add_parser('lab', help='Evaluate built-in deterministic laboratory fixtures')
    lab.add_argument('--export', type=Path, help='Export synthetic fixtures and their public keys to a new directory')
    check = sub.add_parser('audit', help='Audit one locally supplied normalized request fixture')
    check.add_argument('case', type=Path)
    check.add_argument('--key-file', required=True, type=Path, help='Raw HMAC key bytes; never included in output')
    for command in (lab, check):
        command.add_argument('--python-only', action='store_true')
        command.add_argument('--json', action='store_true')
        command.add_argument('--output', type=Path, help='Write a new JSON report')
    args = parser.parse_args(argv)
    try:
        if args.command == 'lab':
            cases = [(case, LAB_KEY) for case in examples()] + [(rfc_example(), RFC_KEY)]
            if args.export:
                args.export.mkdir(parents=True, exist_ok=False)
                for case, key in cases:
                    write_json(args.export / (case['id'] + '.json'), case)
                (args.export / 'lab.key').write_bytes(LAB_KEY)
                (args.export / 'rfc.key').write_bytes(RFC_KEY)
        else:
            key = args.key_file.read_bytes()
            if not key:
                raise ValueError('Key file is empty')
            cases = [(load_case(args.case), key)]
        with tempfile.TemporaryDirectory(prefix='sigdrift-') as directory:
            go = None if args.python_only else GoEngine(directory)
            results = [audit(case, key, go) for case, key in cases]
        emit(results, args.output, args.json)
        if args.command == 'audit':
            return {'clear': 0, 'review': 1, 'rejected': 1, 'inconclusive': 2}[results[0]['status']]
        expected = ['clear', 'review', 'review', 'rejected', 'review', 'review']
        return 0 if [r['status'] for r in results] == expected and all('ENGINE_DISAGREEMENT' not in [f['code'] for f in r['findings']] for r in results) else 1
    except (ValueError, KeyError, TypeError, OSError, AttributeError, RuntimeError, subprocess.SubprocessError) as exc:
        print('sigdrift: ' + str(exc), file=sys.stderr)
        return 2

if __name__ == '__main__':
    raise SystemExit(main())
