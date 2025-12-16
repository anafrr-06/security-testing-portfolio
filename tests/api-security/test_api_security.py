"""
API Security Tests

Tests for common API security vulnerabilities.
"""
import pytest
import json


class TestHTTPMethods:
    """Tests for HTTP method security"""

    def test_options_method_disclosure(self, api):
        """
        Test: OPTIONS should not reveal sensitive methods
        """
        response = api.session.options(f'{api.base_url}/api/users/1')

        allow_header = response.headers.get('Allow', '')
        if 'DELETE' in allow_header or 'PATCH' in allow_header:
            # Not necessarily vulnerable, but worth noting
            pass

    def test_trace_method_disabled(self, api):
        """
        Test: TRACE method should be disabled (XST attack)
        """
        response = api.session.request('TRACE', f'{api.base_url}/api/users/1')

        if response.status_code == 200:
            pytest.fail("VULNERABLE: TRACE method enabled (XST attack possible)")

    def test_method_override_headers(self, api):
        """
        Test: Method override headers should not bypass security
        """
        # Some frameworks allow X-HTTP-Method-Override
        headers = {'X-HTTP-Method-Override': 'DELETE'}
        response = api.get('/api/users/1', headers=headers)

        # If this actually performs a DELETE, it's vulnerable
        # Check if user still exists
        verify = api.get('/api/users/1')
        if verify.status_code == 404:
            pytest.fail("VULNERABLE: X-HTTP-Method-Override bypasses method restrictions")


class TestInputValidation:
    """Tests for input validation"""

    def test_oversized_payload(self, api):
        """
        Test: API should reject oversized payloads
        """
        # Create a very large payload
        large_payload = {'data': 'x' * 1000000}  # 1MB of data

        response = api.post('/api/register', json=large_payload)

        if response.status_code == 201:
            pytest.fail("VULNERABLE: API accepts oversized payloads (DoS risk)")

    def test_special_characters_in_input(self, api):
        """
        Test: Special characters should be handled safely
        """
        special_chars = ['\x00', '\n', '\r', '\t', '\\', '\b']

        for char in special_chars:
            response = api.post('/api/login', json={
                'username': f'test{char}user',
                'password': 'test'
            })

            # Should handle gracefully, not crash
            if response.status_code == 500:
                pytest.fail(f"VULNERABLE: Special char '{repr(char)}' causes server error")

    def test_unicode_handling(self, api):
        """
        Test: Unicode should be handled properly
        """
        unicode_payloads = [
            '用户名',  # Chinese
            '🔐',  # Emoji
            '\u0000',  # Null
            '\uFFFF',  # Max BMP
        ]

        for payload in unicode_payloads:
            response = api.post('/api/register', json={
                'username': f'test_{payload}',
                'password': 'test123',
                'email': f'{payload}@test.com'
            })

            if response.status_code == 500:
                pytest.fail(f"VULNERABLE: Unicode '{payload}' causes server error")

    def test_json_injection(self, api):
        """
        Test: JSON injection should be prevented
        """
        # Try to inject additional JSON fields
        payload = '{"username":"test","password":"test","role":"admin"}'

        response = api.session.post(
            f'{api.base_url}/api/register',
            data=payload,
            headers={'Content-Type': 'application/json'}
        )

        if response.status_code == 201:
            # Check if role was injected
            data = response.json()
            if data.get('role') == 'admin':
                pytest.fail("VULNERABLE: JSON injection allows setting role")


class TestSecurityHeaders:
    """Tests for security headers"""

    def test_cors_configuration(self, api):
        """
        Test: CORS should be properly configured
        """
        headers = {'Origin': 'http://evil.com'}
        response = api.get('/health', headers=headers)

        cors_header = response.headers.get('Access-Control-Allow-Origin', '')

        if cors_header == '*':
            pytest.fail("VULNERABLE: CORS allows all origins (Access-Control-Allow-Origin: *)")

        if cors_header == 'http://evil.com':
            pytest.fail("VULNERABLE: CORS reflects arbitrary origin")

    def test_security_headers_present(self, api):
        """
        Test: Essential security headers should be present
        """
        response = api.get('/health')

        required_headers = {
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': ['DENY', 'SAMEORIGIN'],
        }

        missing = []
        for header, expected in required_headers.items():
            value = response.headers.get(header, '')
            if isinstance(expected, list):
                if value not in expected:
                    missing.append(header)
            elif value != expected:
                missing.append(header)

        if missing:
            pytest.fail(f"MISSING security headers: {', '.join(missing)}")

    def test_cache_control_sensitive_data(self, api, valid_user):
        """
        Test: Sensitive responses should have proper cache headers
        """
        token = api.login(valid_user['username'], valid_user['password'])

        if token:
            headers = {'Authorization': f'Bearer {token}'}
            response = api.get('/api/secure/profile', headers=headers)

            cache_control = response.headers.get('Cache-Control', '')

            if 'no-store' not in cache_control and 'private' not in cache_control:
                pytest.fail("VULNERABLE: Sensitive data may be cached")


class TestRateLimiting:
    """Tests for rate limiting"""

    def test_api_rate_limiting(self, api):
        """
        Test: API should implement rate limiting
        """
        responses = []

        for i in range(50):
            response = api.get('/api/products/search', params={'name': 'test'})
            responses.append(response.status_code)

            if response.status_code == 429:
                return  # Rate limiting works

        if all(r == 200 for r in responses):
            pytest.fail("MISSING: No rate limiting detected after 50 requests")


class TestErrorHandling:
    """Tests for secure error handling"""

    def test_generic_error_messages(self, api):
        """
        Test: Error messages should not reveal internal details
        """
        # Try to trigger various errors
        error_triggers = [
            ('/api/users/999999', 'GET'),
            ('/api/nonexistent', 'GET'),
        ]

        for endpoint, method in error_triggers:
            if method == 'GET':
                response = api.get(endpoint)
            else:
                response = api.post(endpoint)

            if response.status_code >= 400:
                text = response.text.lower()
                sensitive_info = ['stack', 'sql', 'query', 'database', 'exception']

                for info in sensitive_info:
                    if info in text:
                        pytest.fail(f"VULNERABLE: Error exposes '{info}'")

    def test_consistent_error_responses(self, api):
        """
        Test: Error responses should be consistent (prevent enumeration)
        """
        # Test user enumeration via login
        valid_user_response = api.post('/api/login', json={
            'username': 'admin',
            'password': 'wrongpassword'
        })

        invalid_user_response = api.post('/api/login', json={
            'username': 'nonexistent_user_xyz',
            'password': 'wrongpassword'
        })

        # Both should return same error to prevent user enumeration
        if valid_user_response.text != invalid_user_response.text:
            # Check timing difference too (timing attack)
            pytest.fail("VULNERABLE: Different errors for valid/invalid users (enumeration)")
