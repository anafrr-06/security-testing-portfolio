"""
OWASP A07:2021 - Identification and Authentication Failures

Tests for authentication and session management vulnerabilities.
Reference: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
"""
import pytest
import jwt
import time


class TestWeakPasswords:
    """Tests for weak password policies"""

    def test_allows_weak_password(self, api):
        """
        Test: System should reject weak passwords
        Vulnerability: No password strength requirements
        """
        weak_passwords = ['123', 'password', 'abc', '1234']

        for weak_pwd in weak_passwords:
            response = api.post('/api/register', json={
                'username': f'weakuser_{weak_pwd}',
                'password': weak_pwd,
                'email': f'weak_{weak_pwd}@test.com'
            })

            if response.status_code == 201:
                pytest.fail(f"VULNERABLE: Weak password '{weak_pwd}' was accepted")

    def test_password_in_response(self, api, valid_user):
        """
        Test: Password should never be returned in API responses
        """
        response = api.post('/api/login', json=valid_user)

        if response.status_code == 200:
            data = response.json()
            if 'password' in str(data):
                pytest.fail("VULNERABLE: Password exposed in login response")


class TestJWTSecurity:
    """Tests for JWT implementation security"""

    def test_weak_jwt_secret(self, api, valid_user):
        """
        Test: JWT secret should not be easily guessable
        Vulnerability: Using weak/common secrets like 'secret123'
        """
        # Login to get a valid token
        response = api.post('/api/login', json=valid_user)
        if response.status_code != 200:
            pytest.skip("Could not login to test JWT")

        token = response.json().get('token')

        # Try to decode with common weak secrets
        weak_secrets = ['secret', 'secret123', 'password', 'key', '123456']

        for secret in weak_secrets:
            try:
                decoded = jwt.decode(token, secret, algorithms=['HS256'])
                pytest.fail(f"VULNERABLE: JWT uses weak secret '{secret}'")
            except jwt.InvalidSignatureError:
                continue

    def test_jwt_algorithm_none(self, api, valid_user):
        """
        Test: JWT should not accept 'none' algorithm
        Vulnerability: Accepting unsigned tokens
        """
        # Login to get valid token structure
        response = api.post('/api/login', json=valid_user)
        if response.status_code != 200:
            pytest.skip("Could not login")

        token = response.json().get('token')
        decoded = jwt.decode(token, options={"verify_signature": False})

        # Create token with 'none' algorithm
        malicious_token = jwt.encode(decoded, '', algorithm='none')

        # Try to use the unsigned token
        response = api.get('/api/verify-token', headers={
            'Authorization': f'Bearer {malicious_token}'
        })

        if response.status_code == 200:
            pytest.fail("VULNERABLE: JWT accepts 'none' algorithm")

    def test_jwt_expiration(self, api, valid_user):
        """
        Test: JWT should have reasonable expiration time
        """
        response = api.post('/api/login', json=valid_user)
        if response.status_code != 200:
            pytest.skip("Could not login")

        token = response.json().get('token')
        decoded = jwt.decode(token, options={"verify_signature": False})

        if 'exp' not in decoded:
            pytest.fail("VULNERABLE: JWT has no expiration")

        exp_time = decoded['exp']
        current_time = time.time()
        hours_until_exp = (exp_time - current_time) / 3600

        if hours_until_exp > 24:
            pytest.fail(f"VULNERABLE: JWT expires in {hours_until_exp:.1f} hours (too long)")


class TestBruteForce:
    """Tests for brute force protection"""

    def test_no_rate_limiting_on_login(self, api):
        """
        Test: Login endpoint should have rate limiting
        Vulnerability: No protection against brute force attacks
        """
        failed_attempts = 0

        # Try 20 rapid login attempts
        for i in range(20):
            response = api.post('/api/login', json={
                'username': 'admin',
                'password': f'wrong_password_{i}'
            })

            if response.status_code == 401:
                failed_attempts += 1
            elif response.status_code == 429:
                # Rate limited - good!
                return

        if failed_attempts >= 20:
            pytest.fail("VULNERABLE: No rate limiting on login (20 attempts allowed)")

    def test_no_rate_limiting_on_password_reset(self, api):
        """
        Test: Password reset should have rate limiting
        """
        for i in range(10):
            response = api.post('/api/password-reset', json={
                'email': f'test{i}@example.com'
            })

            if response.status_code == 429:
                return  # Rate limited - good!

        pytest.fail("VULNERABLE: No rate limiting on password reset")


class TestSessionManagement:
    """Tests for session security"""

    def test_token_in_url(self, api, valid_user):
        """
        Test: Tokens should not be accepted in URL parameters
        """
        response = api.post('/api/login', json=valid_user)
        if response.status_code != 200:
            pytest.skip("Could not login")

        token = response.json().get('token')

        # Token in URL is insecure (logged in server logs, browser history)
        response = api.get(f'/api/secure/profile?token={token}')

        if response.status_code == 200:
            pytest.fail("VULNERABLE: Token accepted in URL parameter")
