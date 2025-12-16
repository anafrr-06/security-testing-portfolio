# Security Testing Portfolio

Automated security testing suite demonstrating OWASP Top 10 vulnerability detection and API security testing.

## Test Coverage

| Category | Vulnerabilities Tested |
|----------|----------------------|
| **Injection** | SQL Injection, Command Injection |
| **Broken Auth** | Weak passwords, JWT security, Brute force |
| **Sensitive Data** | Data exposure, Password storage, Information disclosure |
| **Broken Access** | IDOR, Privilege escalation, Missing auth |
| **XSS** | Reflected XSS, Stored XSS, DOM XSS |
| **API Security** | Headers, Rate limiting, Input validation |

## Architecture

```
├── api/                    # Intentionally vulnerable API
│   └── src/index.js        # Express API with OWASP vulnerabilities
├── tests/
│   ├── owasp/              # OWASP Top 10 tests
│   │   ├── test_injection.py
│   │   ├── test_broken_auth.py
│   │   ├── test_broken_access.py
│   │   ├── test_sensitive_data.py
│   │   └── test_xss.py
│   └── api-security/       # General API security tests
└── reports/                # Test results
```

## Quick Start

```bash
# Install dependencies
npm install
pip install -r requirements.txt

# Start vulnerable API
npm start

# Run all security tests
python3 -m pytest tests/ -v

# Run specific test categories
python3 -m pytest tests/owasp -v           # OWASP tests
python3 -m pytest tests/api-security -v    # API security tests
```

## Understanding Results

**Tests are designed to FAIL when vulnerabilities are detected.**

- `FAILED` = Vulnerability found (expected for this demo)
- `PASSED` = No vulnerability detected

Example output:
```
test_login_sql_injection_bypass FAILED    # SQL injection works
test_credit_card_in_response FAILED       # Credit card exposed
test_idor_user_profile FAILED             # IDOR vulnerability
```

## Vulnerabilities Demonstrated

### 1. SQL Injection (A03:2021)
```python
# Vulnerable code:
query = f"SELECT * FROM users WHERE username = '{username}'"

# Test detects:
payload = "admin' --"  # Bypasses authentication
```

### 2. Broken Access Control (A01:2021)
```python
# IDOR - Access any user's data:
GET /api/users/1  # No authorization check
GET /api/users/2  # Can access other users
```

### 3. Sensitive Data Exposure (A02:2021)
```python
# API returns sensitive fields:
{
  "user": {
    "credit_card": "4111111111111111",  # Should be masked
    "password": "plaintext"              # Should never be returned
  }
}
```

### 4. Broken Authentication (A07:2021)
```python
# Weak JWT secret:
JWT_SECRET = 'secret123'  # Easily guessable

# No password policy:
password = '123'  # Accepted
```

## Extending Tests

Add new vulnerability tests:

```python
# tests/owasp/test_new_vuln.py
def test_my_vulnerability(api):
    """Test description"""
    response = api.get('/api/endpoint')

    if vulnerable_condition:
        pytest.fail("VULNERABLE: Description of issue")
```

## CI/CD Integration

Tests run automatically on push via GitHub Actions. Results are uploaded as artifacts.

## Disclaimer

This repository contains **intentionally vulnerable code** for educational purposes. Do not use any of this code in production environments.
