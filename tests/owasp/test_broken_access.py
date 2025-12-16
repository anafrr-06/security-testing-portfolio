"""
OWASP A01:2021 - Broken Access Control

Tests for authorization and access control vulnerabilities.
Reference: https://owasp.org/Top10/A01_2021-Broken_Access_Control/
"""
import pytest


class TestIDOR:
    """Insecure Direct Object Reference (IDOR) tests"""

    def test_idor_user_profile(self, api, valid_user):
        """
        Test: Users should not access other users' data
        Vulnerability: No authorization check on user endpoint
        """
        # Get user1's data (we are user1)
        response = api.get('/api/users/2')

        if response.status_code == 200:
            data = response.json()
            # Check if we can see sensitive data
            if 'credit_card' in data or 'password' in data:
                pytest.fail("VULNERABLE: IDOR exposes sensitive user data")
            if data.get('id') == 2:
                pytest.fail("VULNERABLE: Can access other user's profile without auth")

    def test_idor_other_user_orders(self, api, valid_user):
        """
        Test: Users should not access other users' orders
        """
        # Try to access order belonging to another user
        response = api.get('/api/orders/2')  # Order belongs to user3

        if response.status_code == 200:
            data = response.json()
            if data.get('user_id') != 2:  # We are user 2
                pytest.fail("VULNERABLE: IDOR allows accessing other users' orders")

    def test_idor_enumeration(self, api):
        """
        Test: Should not be able to enumerate all users
        """
        users_found = []

        for user_id in range(1, 10):
            response = api.get(f'/api/users/{user_id}')
            if response.status_code == 200:
                users_found.append(response.json())

        if len(users_found) > 1:
            pytest.fail(f"VULNERABLE: Enumerated {len(users_found)} users via IDOR")


class TestPrivilegeEscalation:
    """Privilege escalation tests"""

    def test_mass_assignment_role_escalation(self, api):
        """
        Test: Should not be able to escalate privileges via mass assignment
        Vulnerability: Accepting 'role' field in update request
        """
        # First create a normal user
        api.post('/api/register', json={
            'username': 'escalation_test',
            'password': 'test123',
            'email': 'escalation@test.com'
        })

        # Try to update role to admin
        response = api.put('/api/users/4', json={
            'role': 'admin'
        })

        if response.status_code == 200:
            # Verify if role was changed
            user_response = api.get('/api/users/4')
            if user_response.status_code == 200:
                user = user_response.json()
                if user.get('role') == 'admin':
                    pytest.fail("VULNERABLE: Mass assignment allows privilege escalation")

    def test_horizontal_privilege_escalation(self, api, valid_user):
        """
        Test: User should not modify other users' data
        """
        # Try to update another user's email
        response = api.put('/api/users/1', json={
            'email': 'hacked@evil.com'
        })

        if response.status_code == 200 and response.json().get('updated', 0) > 0:
            pytest.fail("VULNERABLE: Can modify other users' data")


class TestMissingAuthentication:
    """Tests for missing authentication"""

    def test_unauthenticated_access_to_user_data(self, api):
        """
        Test: User data should require authentication
        """
        # Access user data without any authentication
        response = api.get('/api/users/1')

        if response.status_code == 200:
            pytest.fail("VULNERABLE: User data accessible without authentication")

    def test_unauthenticated_access_to_orders(self, api):
        """
        Test: Order data should require authentication
        """
        response = api.get('/api/orders/1')

        if response.status_code == 200:
            pytest.fail("VULNERABLE: Order data accessible without authentication")

    def test_debug_endpoint_accessible(self, api):
        """
        Test: Debug endpoints should not be accessible
        """
        response = api.get('/api/debug')

        if response.status_code == 200:
            data = response.json()
            if 'env' in data or 'memory' in data:
                pytest.fail("VULNERABLE: Debug endpoint exposes sensitive info")


class TestForcedBrowsing:
    """Tests for forced browsing vulnerabilities"""

    def test_admin_endpoints_protected(self, api, valid_user):
        """
        Test: Admin endpoints should require admin role
        """
        # Login as regular user
        token = api.login(valid_user['username'], valid_user['password'])

        if token:
            headers = {'Authorization': f'Bearer {token}'}

            # Try to access admin-like endpoints
            admin_endpoints = [
                '/api/admin',
                '/api/admin/users',
                '/api/users',
                '/api/debug'
            ]

            for endpoint in admin_endpoints:
                response = api.get(endpoint, headers=headers)
                if response.status_code == 200:
                    # Additional check: verify it's actually sensitive data
                    data = response.json()
                    if isinstance(data, list) and len(data) > 1:
                        pytest.fail(f"VULNERABLE: Non-admin can access {endpoint}")
