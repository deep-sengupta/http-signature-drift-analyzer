### An offline security research utility for evaluating the integrity of signed HTTP messages and their consistency with application behaviour.

## Features

- Independent signature verification in Python and Go
- Detection of unsigned components required by application policy
- Comparison of signed values with recorded application observations
- SHA-256 and SHA-512 content digest validation
- Signature expiration, freshness and key identifier checks
- Six reproducible laboratory cases, including an RFC reference vector
- Structured JSON reports and reusable request fixtures
- Cross-engine verification discrepancy detection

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

Requires Python 3.10 or newer. Go is required for dual-engine verification but is optional when using Python-only mode.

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

Run the built-in laboratory.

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

## Scope

Supports a restricted HMAC-SHA256 profile based on RFC 9421 using normalized request fixtures. Laboratory observations are synthetic and do not establish vulnerabilities in real applications. Live scanning and full protocol conformance testing are outside the current scope.

## References

- [RFC 9421: HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421.html)
- [RFC 9530: Digest Fields](https://www.rfc-editor.org/rfc/rfc9530.html)
- [RFC 8941: Structured Field Values for HTTP](https://www.rfc-editor.org/rfc/rfc8941.html)
- [RFC 9421 Appendix B.2.5: HMAC Example](https://www.rfc-editor.org/rfc/rfc9421.html#appendix-B.2.5)
