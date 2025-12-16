"""
OWASP A02:2021 - Cryptographic Failures (Sensitive Data Exposure)

Tests for sensitive data exposure vulnerabilities.
Reference: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
"""
import pytest
import re


class TestSensitiveDataInResponses:
    """Tests for sensitive data exposure in API responses"""

    def test_password_in_login_response(self, api, valid_user):
        """
        Test: Password should never appear in responses
        """
        response = api.post('/api/login', json=valid_user)

        if response.status_code == 200:
            response_text = response.text.lower()
            if 'password' in response_text and valid_user['password'].lower() in response_text:
                pytest.fail("VULNERABLE: Password exposed in login response")

    def test_credit_card_in_response(self, api, valid_user):
        """
        Test: Credit card numbers should be masked or not returned
        """
        response = api.post('/api/login', json=valid_user)

        if response.status_code == 200:
            data = response.json()
            user_data = data.get('user', {})

            if 'credit_card' in user_data:
                cc = user_data['credit_card']
                # Check if full CC is exposed (should be masked like ****1234)
                if cc and len(cc) > 8 and cc.isdigit():
                    pytest.fail(f"VULNERABLE: Full credit card exposed: {cc[:4]}...{cc[-4:]}")

    def test_sensitive_data_in_user_endpoint(self, api):
        """
        Test: User endpoint should not expose sensitive fields
        """
        response = api.get('/api/users/1')

        if response.status_code == 200:
            data = response.json()
            sensitive_fields = ['password', 'credit_card', 'ssn', 'secret']

            for field in sensitive_fields:
                if field in data and data[field]:
                    pytest.fail(f"VULNERABLE: Sensitive field '{field}' exposed")


class TestPasswordStorage:
    """Tests for secure password storage"""

    def test_plaintext_password_storage(self, api):
        """
        Test: Passwords should be hashed, not stored in plaintext
        Vulnerability: If we can see plaintext passwords in responses
        """
        response = api.get('/api/users/1')

        if response.status_code == 200:
            data = response.json()
            password = data.get('password', '')

            # Check if password looks like plaintext (not hashed)
            if password:
                # Hashed passwords typically start with $ or are long hex strings
                is_likely_plaintext = (
                    len(password) < 20 and
                    not password.startswith('$') and
                    not re.match(r'^[a-f0-9]{32,}$', password)
                )
                if is_likely_plaintext:
                    pytest.fail("VULNERABLE: Password appears to be stored in plaintext")


class TestInformationDisclosure:
    """Tests for information disclosure"""

    def test_stack_trace_in_errors(self, api):
        """
        Test: Error responses should not expose stack traces
        """
        # Trigger an error
        response = api.get('/api/products/search', params={'name': "'"})

        if response.status_code >= 400:
            response_text = response.text

            disclosure_patterns = [
                'stack', 'trace', 'at line', '.js:', 'node_modules',
                'TypeError', 'ReferenceError', 'SyntaxError'
            ]

            for pattern in disclosure_patterns:
                if pattern.lower() in response_text.lower():
                    pytest.fail(f"VULNERABLE: Error exposes '{pattern}'")

    def test_server_version_disclosure(self, api):
        """
        Test: Server should not expose version information
        """
        response = api.get('/health')

        # Check response headers
        headers = response.headers
        sensitive_headers = ['X-Powered-By', 'Server']

        for header in sensitive_headers:
            value = headers.get(header, '')
            if value and any(v in value.lower() for v in ['express', 'node', 'nginx', 'apache']):
                pytest.fail(f"VULNERABLE: {header} header exposes: {value}")

    def test_debug_endpoint_exposure(self, api):
        """
        Test: Debug endpoints should not be accessible
        """
        response = api.get('/api/debug')

        if response.status_code == 200:
            data = response.json()

            if 'env' in data:
                env_data = data['env']
                sensitive_env = ['SECRET', 'KEY', 'PASSWORD', 'TOKEN', 'DATABASE']

                for key in env_data.keys():
                    if any(s in key.upper() for s in sensitive_env):
                        pytest.fail(f"VULNERABLE: Debug endpoint exposes {key}")


class TestSecureTransmission:
    """Tests for secure data transmission"""

    def test_sensitive_data_in_url(self, api, valid_user):
        """
        Test: Sensitive data should not be passed in URL parameters
        """
        # This tests if the API accepts credentials in URL
        response = api.get(f'/api/login?username={valid_user["username"]}&password={valid_user["password"]}')

        if response.status_code == 200:
            pytest.fail("VULNERABLE: API accepts credentials in URL parameters")

    def test_token_not_in_url(self, api, valid_user):
        """
        Test: Auth tokens should not be in URL
        """
        token = api.login(valid_user['username'], valid_user['password'])

        if token:
            # Token in URL is logged in server logs, browser history
            response = api.get(f'/api/secure/profile?token={token}')

            if response.status_code == 200:
                pytest.fail("VULNERABLE: Token accepted in URL")
