# SigDrift (HTTP Signature Drift Analyzer)

### An offline security research utility for evaluating the integrity of signed HTTP messages and their consistency with application behaviour.

## Features

* Independent signature verification in Python and Go
* Detection of unsigned components required by application policy
* Comparison of signed values with recorded application observations
* SHA256 and SHA512 content digest validation
* Detection of unsigned, malformed and unverified body digests
* Signature expiration, freshness, replay and key identifier checks
* Detection of differences between Python and Go verification results
* Six reproducible laboratory cases, including an RFC reference vector
* Structured JSON reports with privacy protection and reusable request fixtures

## Workflow

```mermaid
flowchart TD
    A[HTTP Request Fixture] --> B[Python Engine]
    A --> C[Go Engine]
    B --> D[Verification Comparison]
    C --> D
    D --> E[Signature Coverage Analysis]
    E --> F[Body Integrity Validation]
    F --> G[Application Observation Analysis]
    G --> H[Security Audit Report]
```

## Installation

Requires Python 3.10 or newer. Install Go 1.18 or newer to use both verification engines. SigDrift can also run with Python alone and requires no external Python dependencies.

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

Audit using a trusted policy.

```bash
sigdrift audit fixtures/complete-coverage.json --key-file fixtures/lab.key --policy policy.json
```

## Audit Results

| Status | Description | Exit Code |
| --- | --- | --- |
| `clear` | All evaluated checks passed | `0` |
| `review` | Findings or incomplete verification require review | `1` |
| `rejected` | Signature verification failed | `1` |
| `inconclusive` | Verification could not be completed | `2` |

Exit codes apply to the `audit` command. Input and execution errors also return `2`.

## Audit Notes

* Use a raw HMAC key of 32 to 4096 bytes. On POSIX, restrict key access to the owner using `chmod 600`.
* Fixtures are limited to 4 MiB and policy files to 1 MiB.
* Use `--policy` to replace the embedded fixture policy with a trusted JSON file.
* Include a `seen_nonces` array in the trusted policy for replay detection. SigDrift does not store nonce history.
* Without a trusted policy or nonce history, an otherwise valid audit returns `review`.
* Unsupported, malformed and unsigned body digests require review.
* A signed digest without an observed body also requires review.
* JSON reports include body integrity details, signature coverage counts and anonymised component references where applicable.
* SigDrift never overwrites existing reports. On POSIX, only the owner can access new reports.

## Scope

SigDrift supports a subset of RFC 9421 using HMAC with SHA256 and normalised HTTP request fixtures. Content digest validation supports a single SHA256 or SHA512 digest per field.

Laboratory observations are synthetic and do not establish vulnerabilities in real applications. Live scanning and full protocol conformance testing are outside the current scope.

## References

* [RFC 9421: HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421.html)
* [RFC 9530: Digest Fields](https://www.rfc-editor.org/rfc/rfc9530.html)
* [RFC 8941: Structured Field Values for HTTP](https://www.rfc-editor.org/rfc/rfc8941.html)
* [RFC 9421 Appendix B.2.5: HMAC Example](https://www.rfc-editor.org/rfc/rfc9421.html#appendix-B.2.5)
