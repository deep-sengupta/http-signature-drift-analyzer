### An offline security research utility for evaluating the integrity of signed HTTP messages and their consistency with application behaviour.

## Features

* Independent signature verification in Python and Go
* Detection of unsigned components required by application policy
* Comparison of signed values with recorded application observations
* SHA256 and SHA512 content digest validation
* Signature expiration, freshness and key identifier checks
* Six reproducible laboratory cases, including an RFC reference vector
* Structured JSON reports and reusable request fixtures
* Detection of differences between Python and Go verification results

## Workflow

```mermaid
flowchart TD
    A[HTTP Request Fixture] --> B[Signature Verification]
    B --> C[Python Engine]
    B --> D[Go Engine]
    C --> E[Verification Comparison]
    D --> E
    E --> F[Signature Coverage Analysis]
    F --> G[Application Observation Analysis]
    G --> H[Security Audit Report]
```

## Installation

Requires Python 3.10 or newer. Install Go to use both engines. You can also run SigDrift with Python alone.

Run from the project root.

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install .
```

## Usage

Check the installed version.

```bash
sigdrift --version
```

Run the laboratory cases.

```bash
sigdrift lab
```

Run using only the Python engine.

```bash
sigdrift lab --python-only
```

Generate JSON output.

```bash
sigdrift lab --json
```

Export laboratory fixtures and generate an audit report.

```bash
sigdrift lab --export fixtures --output report.json
```

Audit an individual request fixture.

```bash
sigdrift audit fixtures/complete-coverage.json --key-file fixtures/lab.key
```

To replace the fixture’s policy with a trusted JSON file, append `--policy policy.json` to the audit command.

## Audit notes

* Use a raw HMAC key of 32 to 4096 bytes. On POSIX, restrict key access to the owner (`chmod 600`).
* Fixtures are limited to 4 MiB and policy files to 1 MiB.
* For replay checks, include a `seen_nonces` array of previously used nonces for the key in the trusted policy. SigDrift does not store nonce history.
* Without a trusted policy or nonce history, an otherwise valid audit returns `review`.
* SigDrift never overwrites existing reports. On POSIX, only the owner can access new reports.

## Scope

SigDrift supports a subset of RFC 9421 using HMAC with SHA256 and normalized request fixtures. Laboratory observations are synthetic and do not establish vulnerabilities in real applications. Live scanning and full protocol conformance testing are outside the current scope.

## References

* [RFC 9421: HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421.html)
* [RFC 9530: Digest Fields](https://www.rfc-editor.org/rfc/rfc9530.html)
* [RFC 8941: Structured Field Values for HTTP](https://www.rfc-editor.org/rfc/rfc8941.html)
* [RFC 9421 Appendix B.2.5: HMAC Example](https://www.rfc-editor.org/rfc/rfc9421.html#appendix-B.2.5)
