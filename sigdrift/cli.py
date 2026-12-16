import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .engine import ascii_text, component_values, digest_status, verify
from .validation import check_wire_shape, load_case, load_object, read_key, validate_policy, write_private
from .lab import LAB_KEY, RFC_KEY, examples, rfc_example

__version__ = '1.0'

def write_json(path, obj):
    write_private(path, (json.dumps(obj, indent=2, ensure_ascii=True) + '\n').encode('ascii'))


class EngineError(RuntimeError):
    pass


def run_engine(command, *, timeout, **kwargs):
    try:
        return subprocess.run(command, capture_output=True, timeout=timeout, **kwargs)
    except subprocess.TimeoutExpired as exc:
        raise EngineError('ENGINE_TIMEOUT') from exc
    except OSError as exc:
        raise EngineError('ENGINE_LAUNCH_FAILED') from exc


def engine_failure(code):
    return {'error': 'Go verification unavailable', 'code': code}


class GoEngine:
    def __init__(self, directory):
        go = shutil.which('go')
        if not go:
            raise EngineError('GO_NOT_FOUND')
        self.binary = Path(directory) / ('sigdrift-engine.exe' if os.name == 'nt' else 'sigdrift-engine')
        source = Path(__file__).with_name('go_engine.go')
        env = {**os.environ, 'GOPROXY': 'off', 'GOSUMDB': 'off', 'GOTOOLCHAIN': 'local', 'CGO_ENABLED': '0'}
        version = run_engine([go, 'version'], timeout=10, env=env)
        match = re.match(rb'go version go([0-9]{1,3})[.]([0-9]{1,3})(?:[.]|rc|beta| |$)', version.stdout)
        if version.returncode or not match:
            raise EngineError('GO_INVALID_TOOLCHAIN')
        if tuple(map(int, match.groups())) < (1, 18):
            raise EngineError('GO_VERSION_UNSUPPORTED')
        result = run_engine([go, 'build', '-o', str(self.binary), str(source)], timeout=120, env=env)
        if result.returncode or not self.binary.is_file():
            raise EngineError('ENGINE_BUILD_FAILED')

    def verify(self, case, key):
        payload = {
            'request': {k: case['request'][k] for k in ('derived', 'headers')},
            'signature': {k: case['signature'][k] for k in ('components', 'parameters', 'value_b64')},
        }
        payload['key_b64'] = base64.b64encode(key).decode('ascii')
        try:
            result = run_engine([str(self.binary)], input=json.dumps(payload).encode('ascii'), timeout=10)
        except EngineError as exc:
            return engine_failure(str(exc))
        if result.returncode == 2 and result.stderr.strip() == b'INVALID_SIGNATURE_INPUT':
            return {'error': 'Invalid signature input', 'code': 'INVALID_SIGNATURE_INPUT'}
        if result.returncode:
            return engine_failure('ENGINE_EXECUTION_FAILED')
        try:
            outcome = json.loads(result.stdout)
        except (ValueError, RecursionError):
            return engine_failure('ENGINE_PROTOCOL_ERROR')
        if (not isinstance(outcome, dict) or outcome.keys() != {'valid', 'base_sha256'}
                or type(outcome['valid']) is not bool or not isinstance(outcome['base_sha256'], str)
                or not re.fullmatch('[0-9a-f]{64}', outcome['base_sha256'])):
            return engine_failure('ENGINE_PROTOCOL_ERROR')
        return outcome

def checked_verify(case, key):
    try:
        return verify(case, key)
    except (ValueError, TypeError, KeyError, AttributeError):
        return {'error': 'Invalid signature input', 'code': 'INVALID_SIGNATURE_INPUT'}

def audit(case, key, go, *, external=False, trusted_policy=None):
    if not isinstance(case.get('id'), str):
        raise ValueError('Case id must be a string')
    policy = trusted_policy if trusted_policy is not None else case.get('policy', {})
    validate_policy(policy)
    check_wire_shape(case)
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
        if 'error' in other and other['code'] != 'INVALID_SIGNATURE_INPUT':
            record(other['code'], 'error', 'Go engine did not return a verification result.')
            return {'id': case['id'], 'engines': engines, 'status': 'inconclusive', 'findings': findings}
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
    digest_signed = 'content-digest' in covered
    if digest == 'unsupported':
        record('BODY_DIGEST_UNSUPPORTED', 'warning', 'The digest format or algorithm is outside the supported profile.')
    elif digest == 'malformed':
        record('MALFORMED_CONTENT_DIGEST', 'high', 'The content digest has invalid syntax, encoding or length.')
    elif digest == 'not_observed' and digest_signed:
        record('BODY_NOT_OBSERVED', 'warning', 'Body bytes were unavailable for comparison with the signed digest.')
    elif digest == 'invalid':
        record('BODY_DIGEST_MISMATCH', 'high', 'The supplied content bytes do not match the declared digest.')
    required_digest = policy.get('require_body_digest', False)
    if not digest_signed and (required_digest or 'content-digest' in values):
        record('BODY_DIGEST_NOT_SIGNED', 'high' if required_digest else 'warning',
               'The signature does not cover a content-digest field.')
    if required_digest and digest != 'valid':
        record('BODY_DIGEST_NOT_VALIDATED', 'warning', 'Required body digest was not successfully validated.')
    params = dict(case['signature']['parameters'])
    if 'expected_keyid' in policy and params.get('keyid') != policy['expected_keyid']:
        record('KEY_ID_MISMATCH', 'high', 'Signature key identifier does not match the configured policy.')
    if external:
        if trusted_policy is None:
            record('UNTRUSTED_POLICY', 'warning', 'Supply --policy to evaluate independently of fixture policy.')
        if trusted_policy is None or 'seen_nonces' not in trusted_policy:
            record('REPLAY_NOT_EVALUATED', 'warning', 'No trusted nonce history supplied.')
        elif not params.get('nonce'):
            record('MISSING_NONCE', 'high', 'Replay check requires a signed nonce.')
        elif params['nonce'] in trusted_policy['seen_nonces']:
            record('REPEATED_NONCE', 'high', 'Signed nonce appears in supplied history.')
        if 'expires' not in params and 'max_age_seconds' not in policy:
            record('NO_FRESHNESS_BOUND', 'warning', 'No expiration or maximum age supplied.')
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
    return {'id': case['id'], 'engines': engines, 'status': status, 'covered_components': sorted(covered), 'body_digest': digest,
            'body_integrity': {'observed': 'body_b64' in case['request'], 'digest_present': 'content-digest' in values,
                               'digest_signed': digest_signed, 'authenticated': digest_signed and digest == 'valid'},
            'findings': findings}

def redact_external(result, case, policy):
    result['id'] = 'external'
    if 'covered_components' in result:
        result['covered_count'] = len(result.pop('covered_components'))
    aliases = {name: f'signed-{i}' for i, name in enumerate(case['signature']['components'], 1)}
    for i, name in enumerate(case.get('application', {}), 1):
        aliases.setdefault(name, f'observed-{i}')
    for finding in result['findings']:
        if 'component' in finding and (policy is None or finding['component'] not in policy.get('required_components', [])):
            name = finding.pop('component')
            finding['component_ref'] = aliases.get(name, 'policy-field')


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
            if 'body_integrity' in result:
                integrity = result['body_integrity']
                print(f"  body digest: {result['body_digest']} | signed: {integrity['digest_signed']} | authenticated: {integrity['authenticated']}")
            for item in result['findings']:
                label = item.get('component', item.get('component_ref'))
                target = f' ({label})' if label else ''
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
    check.add_argument('--policy', type=Path, help='Trusted JSON policy replacing fixture policy. '
                       'Optional seen_nonces is a read-only array of prior nonces for this key. '
                       'Supply evaluation_time and max_age_seconds for historical age checks.')
    check.add_argument('--key-file', required=True, type=Path, help='32-4096 raw HMAC key bytes, owner-only on POSIX')
    for command in (lab, check):
        command.add_argument('--python-only', action='store_true')
        command.add_argument('--json', action='store_true')
        command.add_argument('--output', type=Path, help='Write a new JSON report')
    args = parser.parse_args(argv)
    try:
        policy = None
        if args.command == 'lab':
            cases = [(case, LAB_KEY) for case in examples()] + [(rfc_example(), RFC_KEY)]
            if args.export:
                args.export.mkdir(mode=0o700, parents=True, exist_ok=False)
                for case, key in cases:
                    write_json(args.export / (case['id'] + '.json'), case)
                write_private(args.export / 'lab.key', LAB_KEY)
                write_private(args.export / 'rfc.key', RFC_KEY)
        else:
            key = read_key(args.key_file)
            if args.policy is not None:
                policy = load_object(args.policy, 1024 * 1024)
                validate_policy(policy)
            cases = [(load_case(args.case), key)]
        with tempfile.TemporaryDirectory(prefix='sigdrift-') as directory:
            go = None if args.python_only else GoEngine(directory)
            results = [audit(case, key, go, external=args.command == 'audit', trusted_policy=policy)
                       for case, key in cases]
        if args.command == 'audit':
            redact_external(results[0], cases[0][0], policy)
        emit(results, args.output, args.json)
        if args.command == 'audit':
            return {'clear': 0, 'review': 1, 'rejected': 1, 'inconclusive': 2}[results[0]['status']]
        expected = ['clear', 'review', 'review', 'rejected', 'review', 'review']
        return 0 if [r['status'] for r in results] == expected and all('ENGINE_DISAGREEMENT' not in [f['code'] for f in r['findings']] for r in results) else 1
    except PermissionError:
        print('sigdrift: permission denied. Check file access and owner-only key permissions.', file=sys.stderr)
        return 2
    except FileExistsError:
        print('sigdrift: output already exists', file=sys.stderr)
        return 2
    except EngineError as exc:
        message = 'Check the Go 1.18+ toolchain or use --python-only.'
        if args.json:
            print(json.dumps({'error': {'code': str(exc), 'detail': message}}))
        else:
            print(f'sigdrift: {exc}. {message}', file=sys.stderr)
        return 2
    except (ValueError, KeyError, TypeError, OSError, AttributeError, OverflowError):
        print('sigdrift: check input format, file limits, policy and key length (32-4096 bytes)', file=sys.stderr)
        return 2

if __name__ == '__main__':
    raise SystemExit(main())
