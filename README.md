<h3>An offline security research utility for evaluating the integrity of signed HTTP messages and their consistency with application behaviour.</h3>

<h2>Features</h2>

* Independent signature verification in Python and Go
* Detection of unsigned components required by application policy
* Comparison of signed values with recorded application observations
* SHA256 and SHA512 content digest validation
* Signature expiration, freshness and key identifier checks
* Six reproducible laboratory cases, including an RFC reference vector
* Structured JSON reports and reusable request fixtures

<h2>Workflow</h2>

```mermaid
flowchart TD
    A[Local request fixture and key] --> B[Reconstruct signature base]
    B --> C[Python engine]
    B --> D[Go engine]
    C --> E[Compare verification results]
    D --> E
    E --> F{Verification outcome}
    F -->|Valid| G[Evaluate coverage and application observations]
    F -->|Invalid or error| H[Record rejection or inconclusive result]
    G --> I[Validate digest and signature policy]
    I --> J[Generate report]
    H --> J
```

<h2>Installation</h2>

Requires Python 3.10 or newer and Go for dual engine verification. Run from the project root.

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install .
MODULE=$(python3 -c 'from pathlib import Path; print(next(p.name for p in Path(".").iterdir() if (p / "__main__.py").is_file()))')
```

<h2>Usage</h2>

```bash
python3 -m "$MODULE" lab
python3 -m "$MODULE" lab --python-only
python3 -m "$MODULE" lab --json
python3 -m "$MODULE" lab --export fixtures --output report.json
python3 -m "$MODULE" audit fixtures/complete-coverage.json --key-file fixtures/lab.key
```

Supports a restricted HMAC SHA256 profile using normalized request fixtures. Laboratory observations are synthetic and do not establish vulnerabilities in real applications. Live scanning and full protocol conformance testing are outside the current scope.

<h2>References</h2>

* [RFC 9421: HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421.html)
* [RFC 9530: Digest Fields](https://www.rfc-editor.org/rfc/rfc9530.html)
* [RFC 8941: Structured Field Values for HTTP](https://www.rfc-editor.org/rfc/rfc8941.html)
* [RFC 9421 Appendix B.2.5: HMAC Example](https://www.rfc-editor.org/rfc/rfc9421.html#appendix-B.2.5)
