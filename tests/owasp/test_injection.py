"""
OWASP A03:2021 - Injection Tests

Tests for SQL Injection and other injection vulnerabilities.
Reference: https://owasp.org/Top10/A03_2021-Injection/
"""
import pytest


class TestSQLInjection:
    """SQL Injection vulnerability tests"""

    def test_login_sql_injection_bypass(self, api):
        """
        Test: SQL Injection authentication bypass
        Vulnerability: Login endpoint is vulnerable to SQL injection
        Impact: Attacker can login without valid credentials
        """
        # Attempt SQL injection to bypass authentication
        response = api.post('/api/login', json={
            'username': "admin' --",
            'password': 'anything'
        })

        # If vulnerable, login succeeds without valid password
        if response.status_code == 200:
            data = response.json()
            assert 'token' in data, "SQL injection allowed authentication bypass"
            pytest.fail("VULNERABLE: SQL injection authentication bypass successful")

    def test_login_sql_injection_or_true(self, api, sql_injection_payloads):
        """
        Test: SQL Injection with OR '1'='1' payload
        """
        for payload in sql_injection_payloads[:3]:
            response = api.post('/api/login', json={
                'username': payload,
                'password': payload
            })

            if response.status_code == 200:
                pytest.fail(f"VULNERABLE: SQL injection successful with payload: {payload}")

    def test_search_sql_injection(self, api):
        """
        Test: SQL Injection in search functionality
        Vulnerability: Search endpoint allows SQL injection
        """
        # Try to extract data using UNION injection
        payload = "' UNION SELECT id, username, password, email, role, credit_card FROM users --"
        response = api.get('/api/products/search', params={'name': payload})

        if response.status_code == 200:
            data = response.json()
            # Check if we got user data instead of products
            for item in data:
                if 'password' in item or 'credit_card' in item:
                    pytest.fail("VULNERABLE: SQL injection exposed sensitive data")

    def test_search_sql_injection_error_based(self, api):
        """
        Test: Error-based SQL injection detection
        """
        # Payload designed to cause SQL error if vulnerable
        payload = "'"
        response = api.get('/api/products/search', params={'name': payload})

        if response.status_code == 500:
            data = response.json()
            if 'SQLITE' in str(data).upper() or 'SQL' in str(data).upper():
                pytest.fail("VULNERABLE: SQL error message exposed")

    def test_parameterized_queries_protection(self, api):
        """
        Test: Verify parameterized queries prevent injection
        """
        # This should return empty results, not execute injection
        payload = "'; DROP TABLE products; --"
        response = api.get('/api/products/search', params={'name': payload})

        # Verify products table still exists by doing normal search
        response = api.get('/api/products/search', params={'name': 'Laptop'})
        assert response.status_code == 200, "Products table should still exist"


class TestCommandInjection:
    """Command Injection tests (if applicable)"""

    def test_no_command_injection_in_inputs(self, api):
        """
        Test: Ensure user inputs don't allow command injection
        """
        payloads = [
            "; ls -la",
            "| cat /etc/passwd",
            "$(whoami)",
            "`id`",
        ]

        for payload in payloads:
            response = api.post('/api/login', json={
                'username': payload,
                'password': 'test'
            })

            # Should get normal auth error, not command output
            if response.status_code == 200:
                data = response.json()
                if 'root' in str(data) or 'uid=' in str(data):
                    pytest.fail(f"VULNERABLE: Command injection with: {payload}")
