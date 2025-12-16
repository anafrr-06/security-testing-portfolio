"""
OWASP A03:2021 - Cross-Site Scripting (XSS)

Tests for XSS vulnerabilities.
Reference: https://owasp.org/Top10/A03_2021-Injection/
"""
import pytest
import html


class TestReflectedXSS:
    """Tests for Reflected XSS vulnerabilities"""

    def test_reflected_xss_in_search(self, api, xss_payloads):
        """
        Test: Search input should be sanitized in response
        Vulnerability: User input reflected without encoding
        """
        for payload in xss_payloads:
            response = api.get('/api/search', params={'q': payload})

            if response.status_code == 200:
                # Check if payload is reflected without encoding
                if payload in response.text:
                    # Verify it's actually executable (not encoded)
                    if '<script>' in response.text or 'onerror=' in response.text:
                        pytest.fail(f"VULNERABLE: Reflected XSS with payload: {payload}")

    def test_xss_in_error_messages(self, api):
        """
        Test: Error messages should not reflect unsanitized input
        """
        payload = "<script>alert('XSS')</script>"
        response = api.post('/api/login', json={
            'username': payload,
            'password': 'test'
        })

        if payload in response.text:
            pytest.fail("VULNERABLE: XSS in error message")

    def test_html_encoding_in_responses(self, api):
        """
        Test: HTML special characters should be encoded
        """
        test_input = "<>&'\""
        response = api.get('/api/search', params={'q': test_input})

        if response.status_code == 200:
            # These should be encoded
            dangerous_unencoded = ['<', '>', '"']
            content = response.text

            for char in dangerous_unencoded:
                encoded = html.escape(char)
                if char in content and encoded not in content:
                    pytest.fail(f"VULNERABLE: '{char}' not HTML encoded")


class TestStoredXSS:
    """Tests for Stored XSS vulnerabilities"""

    def test_stored_xss_in_username(self, api):
        """
        Test: Usernames with XSS payloads should be sanitized
        """
        payload = "<script>alert('XSS')</script>"

        # Register user with XSS payload
        response = api.post('/api/register', json={
            'username': payload,
            'password': 'test123',
            'email': 'xss@test.com'
        })

        # If registration succeeded, check if payload is stored as-is
        if response.status_code == 201:
            user_id = response.json().get('id')
            if user_id:
                user_response = api.get(f'/api/users/{user_id}')
                if payload in user_response.text:
                    pytest.fail("VULNERABLE: Stored XSS in username")

    def test_stored_xss_in_email(self, api):
        """
        Test: Email field should reject XSS payloads
        """
        payload = "test@test.com<script>alert('XSS')</script>"

        response = api.post('/api/register', json={
            'username': 'xss_email_test',
            'password': 'test123',
            'email': payload
        })

        if response.status_code == 201:
            user_id = response.json().get('id')
            if user_id:
                user_response = api.get(f'/api/users/{user_id}')
                if '<script>' in user_response.text:
                    pytest.fail("VULNERABLE: Stored XSS in email field")


class TestDOMBasedXSS:
    """Tests for DOM-based XSS indicators"""

    def test_dangerous_javascript_patterns(self, api):
        """
        Test: API should not return potentially dangerous JS patterns
        """
        response = api.get('/api/search', params={'q': 'test'})

        dangerous_patterns = [
            'document.write',
            'innerHTML',
            'eval(',
            'setTimeout(string',
            'setInterval(string',
        ]

        for pattern in dangerous_patterns:
            if pattern in response.text:
                pytest.fail(f"VULNERABLE: Response contains dangerous pattern: {pattern}")


class TestXSSHeaders:
    """Tests for XSS protection headers"""

    def test_content_type_header(self, api):
        """
        Test: API responses should have proper Content-Type
        """
        response = api.get('/api/search', params={'q': 'test'})

        content_type = response.headers.get('Content-Type', '')

        # HTML responses without charset can be vulnerable
        if 'text/html' in content_type and 'charset' not in content_type.lower():
            pytest.fail("VULNERABLE: Content-Type missing charset specification")

    def test_x_content_type_options(self, api):
        """
        Test: X-Content-Type-Options should be set to nosniff
        """
        response = api.get('/health')

        x_content_type = response.headers.get('X-Content-Type-Options', '')

        if x_content_type.lower() != 'nosniff':
            pytest.fail("MISSING: X-Content-Type-Options: nosniff header")

    def test_xss_protection_header(self, api):
        """
        Test: X-XSS-Protection header should be present (legacy browsers)
        """
        response = api.get('/health')

        # Note: This header is deprecated but still useful for old browsers
        xss_protection = response.headers.get('X-XSS-Protection', '')

        # Either should be '1; mode=block' or rely on CSP
        csp = response.headers.get('Content-Security-Policy', '')

        if not xss_protection and not csp:
            pytest.fail("MISSING: XSS protection headers (X-XSS-Protection or CSP)")
