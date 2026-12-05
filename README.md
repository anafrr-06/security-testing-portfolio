# Security Testing Portfolio

Automated security tests (pytest + requests + PyJWT) against a deliberately vulnerable Express/SQLite API, organised by OWASP Top 10 (2021).

The API is the target, not the product: each vulnerability is planted on purpose. The tests are **detections**. Each one runs the exploit and **asserts that it succeeds**. A green run means every planted vulnerability was found. A red test means a detection stopped working, either because the payload broke or because the vulnerability was fixed. A small **control** set does the opposite against the one hardened endpoint: it asserts the attacks are rejected, which shows the suite can tell a defended endpoint from a vulnerable one.

## Results

Last local run: **54 passed** (44 vulnerability detections + 10 controls), 0 skipped, 0 failed.

Mutation check: with login SQL injection fixed (parameterised query) and a strong JWT secret, exactly the 7 matching detections fail and the controls still pass.

## Coverage

| OWASP 2021 | Detected in this API | File |
|------------|----------------------|------|
| A01 Broken Access Control | IDOR on users and orders, unauthenticated profile reads, ID enumeration, mass assignment (self-promotion to admin, overwriting another user's password), open debug endpoint | `vulnerabilities/test_a01_broken_access_control.py` |
| A02 Cryptographic Failures / A05 Misconfiguration | Card numbers and plaintext passwords in responses, stack traces, `process.env` dump, `X-Powered-By`, missing CSP / HSTS / X-Frame-Options / X-Content-Type-Options, cacheable sensitive responses | `vulnerabilities/test_a02_a05_data_exposure.py` |
| A03 Injection | SQLi login bypass (comment and tautology payloads), UNION-based credential dump, boolean-based blind SQLi, error-based leakage, reflected and stored XSS | `vulnerabilities/test_a03_injection.py` |
| A07 Auth Failures | JWT secret cracked with a 7-word list (`secret123`, deliberate), forged admin token accepted, forged `id` reads another user on the "secure" endpoint, no password policy, no brute-force throttling, user enumeration | `vulnerabilities/test_a07_auth_failures.py` |
| Controls | `/api/secure/profile` rejects missing token, token in URL, `alg: none`, wrong secret, tampered payload, stripped signature, expired token, non-pinned algorithm | `controls/test_secure_profile.py` |

## Structure

```
api/src/index.js              # Intentionally vulnerable API (do not deploy)
tests/
├── conftest.py               # Starts a fresh API on a free port, client, login helpers
├── vulnerabilities/          # Detections: assert each exploit works   (marker: vulnerable)
└── controls/                 # Assert the hardened endpoint holds        (marker: control)
pytest.ini                    # Markers, JUnit output to reports/junit.xml
```

`conftest.py` starts its own copy of the API (in-memory SQLite, minimal environment) for every run, so results do not depend on leftover state. Login failures in setup fail the test, they never skip it. Set `API_URL` to test an instance that is already running.

## Running

```bash
npm ci
pip install -r requirements.txt

python3 -m pytest                  # everything
python3 -m pytest -m vulnerable    # detections only
python3 -m pytest -m control       # controls only
```

JUnit XML is written to `reports/junit.xml` (gitignored). `.github/workflows/security-tests.yml` is an example CI configuration that runs the same command with no `|| true`, so a broken detection fails the build.

## Disclaimer

The API contains intentionally vulnerable code for training and test design. Do not deploy it or reuse its code.

## License

MIT, see [LICENSE](LICENSE).

---

**Ana Flavia Roca Rojas** — SDET · AI & Data Quality
[github.com/anafrr-06](https://github.com/anafrr-06)
