"""
API Abuse and Rate Limiting Tests

Tests for API abuse vectors and rate limiting bypass:
- Rate limiting bypass
- Resource exhaustion
- API enumeration
- Mass assignment
- Parameter pollution
"""
import pytest
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed


class TestRateLimitingBypass:
    """Tests for rate limiting bypass techniques"""

    def test_rate_limit_exists(self, api):
        """
        Test: Verify rate limiting is implemented
        """
        responses = []

        # Send rapid requests
        for _ in range(50):
            response = api.get('/api/products')
            responses.append(response.status_code)

        # Should eventually get rate limited (429)
        if 429 not in responses:
            # Check if all succeeded - might indicate no rate limiting
            if all(r == 200 for r in responses):
                pytest.fail("WARNING: No rate limiting detected after 50 rapid requests")

    def test_rate_limit_bypass_headers(self, api):
        """
        Test: Bypass rate limiting via header manipulation
        Vulnerability: Rate limiter uses X-Forwarded-For for client identification
        """
        bypass_headers = [
            {'X-Forwarded-For': '127.0.0.1'},
            {'X-Forwarded-For': '10.0.0.1'},
            {'X-Real-IP': '192.168.1.1'},
            {'X-Originating-IP': '172.16.0.1'},
            {'X-Client-IP': '8.8.8.8'},
            {'CF-Connecting-IP': '1.1.1.1'},
            {'True-Client-IP': '2.2.2.2'},
        ]

        # First, trigger rate limit with normal requests
        for _ in range(30):
            api.get('/api/products')

        # Try bypassing with spoofed headers
        for headers in bypass_headers:
            response = api.get('/api/products', headers=headers)

            if response.status_code == 200:
                # Make more requests with same spoofed header
                success_count = sum(
                    1 for _ in range(20)
                    if api.get('/api/products', headers=headers).status_code == 200
                )

                if success_count == 20:
                    pytest.fail(f"VULNERABLE: Rate limit bypass via {list(headers.keys())[0]}")

    def test_rate_limit_bypass_case_variation(self, api):
        """
        Test: Bypass rate limiting via URL case variation
        """
        urls = [
            '/api/products',
            '/API/products',
            '/Api/Products',
            '/api/PRODUCTS',
            '/api/products/',
            '/api/products?',
        ]

        for url in urls:
            responses = []
            for _ in range(20):
                response = api.get(url)
                responses.append(response.status_code)

            # If all succeed despite rate limiting on main endpoint
            if all(r == 200 for r in responses):
                # This is only a problem if main endpoint is rate limited
                main_resp = api.get('/api/products')
                if main_resp.status_code == 429:
                    pytest.fail(f"VULNERABLE: Rate limit bypass via URL variation: {url}")


class TestResourceExhaustion:
    """Tests for resource exhaustion attacks"""

    def test_large_payload_upload(self, api, valid_user):
        """
        Test: Large payload handling
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}

        # Try progressively larger payloads
        sizes = [1024, 10240, 102400, 1048576]  # 1KB, 10KB, 100KB, 1MB

        for size in sizes:
            large_data = {'data': 'x' * size}
            response = api.post('/api/data', json=large_data, headers=headers)

            # Should reject overly large payloads
            if size > 102400 and response.status_code in [200, 201]:
                pytest.fail(f"WARNING: Accepted payload of {size} bytes without limit")

    def test_deep_json_nesting(self, api, valid_user):
        """
        Test: Deeply nested JSON handling
        Vulnerability: Can cause stack overflow or excessive memory usage
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}

        # Create deeply nested JSON
        def create_nested(depth):
            if depth == 0:
                return "value"
            return {"nested": create_nested(depth - 1)}

        depths = [10, 50, 100, 500]

        for depth in depths:
            nested_data = create_nested(depth)
            response = api.post('/api/data', json=nested_data, headers=headers)

            if depth > 100 and response.status_code in [200, 201]:
                pytest.fail(f"WARNING: Accepted JSON with {depth} levels of nesting")

    def test_array_size_limit(self, api, valid_user):
        """
        Test: Large array handling
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}

        # Try large arrays
        sizes = [100, 1000, 10000]

        for size in sizes:
            large_array = {'items': list(range(size))}
            response = api.post('/api/cart/bulk', json=large_array, headers=headers)

            if size > 1000 and response.status_code in [200, 201]:
                pytest.fail(f"WARNING: Accepted array with {size} items")

    def test_concurrent_connections(self, api):
        """
        Test: Concurrent connection handling
        """
        results = []

        def make_request():
            try:
                response = api.get('/api/products')
                return response.status_code
            except Exception as e:
                return str(e)

        # Open many concurrent connections
        with ThreadPoolExecutor(max_workers=50) as executor:
            futures = [executor.submit(make_request) for _ in range(100)]
            results = [f.result() for f in as_completed(futures)]

        # Count errors
        errors = [r for r in results if isinstance(r, str) or r >= 500]

        if len(errors) > 50:
            pytest.fail(f"WARNING: {len(errors)}/100 requests failed under concurrent load")


class TestAPIEnumeration:
    """Tests for API enumeration vulnerabilities"""

    def test_user_enumeration_via_login(self, api):
        """
        Test: User enumeration through login error messages
        """
        # Try with known/unknown usernames
        known_user_resp = api.post('/api/login', json={
            'username': 'admin',
            'password': 'wrongpassword'
        })

        unknown_user_resp = api.post('/api/login', json={
            'username': 'nonexistent_user_12345',
            'password': 'wrongpassword'
        })

        # Different error messages indicate user enumeration
        if known_user_resp.text != unknown_user_resp.text:
            if 'user not found' in unknown_user_resp.text.lower():
                pytest.fail("VULNERABLE: User enumeration via different error messages")
            if 'invalid password' in known_user_resp.text.lower():
                pytest.fail("VULNERABLE: Login reveals if username exists")

    def test_user_enumeration_via_registration(self, api):
        """
        Test: User enumeration through registration
        """
        # Try to register with existing username
        response = api.post('/api/register', json={
            'username': 'admin',
            'password': 'test123',
            'email': 'test@test.com'
        })

        if 'already exists' in response.text.lower() or 'taken' in response.text.lower():
            pytest.fail("VULNERABLE: User enumeration via registration (reveals existing users)")

    def test_user_enumeration_via_password_reset(self, api):
        """
        Test: User enumeration through password reset
        """
        known_email_resp = api.post('/api/password-reset', json={
            'email': 'admin@test.com'
        })

        unknown_email_resp = api.post('/api/password-reset', json={
            'email': 'nonexistent12345@test.com'
        })

        # Different responses indicate enumeration
        if known_email_resp.status_code != unknown_email_resp.status_code:
            pytest.fail("VULNERABLE: Email enumeration via password reset (different status codes)")

        if known_email_resp.text != unknown_email_resp.text:
            if 'not found' in unknown_email_resp.text.lower():
                pytest.fail("VULNERABLE: Email enumeration via password reset (different messages)")

    def test_id_enumeration(self, api, valid_user):
        """
        Test: Sequential ID enumeration
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}

        accessible_ids = []

        # Try sequential IDs
        for user_id in range(1, 20):
            response = api.get(f'/api/users/{user_id}', headers=headers)

            if response.status_code == 200:
                accessible_ids.append(user_id)

        if len(accessible_ids) > 1:
            pytest.fail(f"VULNERABLE: Can enumerate user IDs: {accessible_ids[:5]}...")


class TestMassAssignment:
    """Tests for mass assignment vulnerabilities"""

    def test_privilege_escalation_via_registration(self, api):
        """
        Test: Privilege escalation during registration
        """
        response = api.post('/api/register', json={
            'username': 'testuser123',
            'password': 'password123',
            'email': 'test@test.com',
            'role': 'admin',
            'isAdmin': True,
            'admin': True,
            'permissions': ['admin', 'superuser']
        })

        if response.status_code in [200, 201]:
            user_data = response.json() if response.text else {}

            if user_data.get('role') == 'admin' or user_data.get('isAdmin'):
                pytest.fail("VULNERABLE: Mass assignment - can set admin role during registration")

    def test_field_injection_on_update(self, api, valid_user):
        """
        Test: Injecting protected fields during profile update
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}

        # Get original profile
        original = api.get('/api/secure/profile', headers=headers).json()
        original_role = original.get('role', 'user')

        # Try to inject privileged fields
        response = api.put('/api/secure/profile', json={
            'name': 'Test User',
            'role': 'admin',
            'isAdmin': True,
            'balance': 999999,
            'verified': True,
            'emailVerified': True
        }, headers=headers)

        if response.status_code == 200:
            updated = api.get('/api/secure/profile', headers=headers).json()

            if updated.get('role') != original_role:
                pytest.fail("VULNERABLE: Mass assignment - role changed via profile update")
            if updated.get('balance', 0) == 999999:
                pytest.fail("VULNERABLE: Mass assignment - balance manipulated")

    def test_hidden_field_manipulation(self, api, valid_user):
        """
        Test: Manipulating hidden/internal fields
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}

        # Try to set internal fields
        internal_fields = {
            '_id': '1',
            '__v': 0,
            'createdAt': '2020-01-01',
            'updatedAt': '2020-01-01',
            'internal_notes': 'hacked',
            'password_hash': 'x',
        }

        response = api.put('/api/secure/profile', json=internal_fields, headers=headers)

        if response.status_code == 200:
            updated = api.get('/api/secure/profile', headers=headers).json()

            for field in ['_id', 'internal_notes', 'password_hash']:
                if field in updated:
                    pytest.fail(f"VULNERABLE: Can manipulate internal field: {field}")


class TestParameterPollution:
    """Tests for HTTP Parameter Pollution"""

    def test_hpp_in_query_params(self, api):
        """
        Test: HTTP Parameter Pollution in query string
        """
        # Same parameter multiple times
        response = api.get('/api/products', params=[
            ('category', 'electronics'),
            ('category', 'admin'),
        ])

        if response.status_code == 200:
            data = response.json() if response.text else []

            # Check if got admin-only data
            for item in data if isinstance(data, list) else []:
                if item.get('restricted') or 'admin' in str(item).lower():
                    pytest.fail("VULNERABLE: HPP bypassed category filter")

    def test_hpp_in_post_body(self, api, valid_user):
        """
        Test: Parameter pollution in POST body
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}

        # JSON with duplicate keys (last one typically wins in Python)
        # Send as raw string to test server parsing
        raw_json = '{"productId": "1", "quantity": 1, "price": 100, "price": 0}'

        response = api.post('/api/cart/items',
                           data=raw_json,
                           headers={**headers, 'Content-Type': 'application/json'})

        if response.status_code in [200, 201]:
            cart = api.get('/api/cart', headers=headers).json()

            for item in cart.get('items', []):
                if item.get('price', 1) == 0:
                    pytest.fail("VULNERABLE: HPP in POST body - price set to 0")

    def test_array_parameter_injection(self, api, valid_user):
        """
        Test: Array parameter injection
        """
        token = api.login(valid_user['username'], valid_user['password'])
        if not token:
            pytest.skip("Cannot login")

        headers = {'Authorization': f'Bearer {token}'}

        # Try to inject array where scalar expected
        response = api.post('/api/cart/items', json={
            'productId': ['1', '2', '3'],  # Array instead of single ID
            'quantity': [100, 200, 300]
        }, headers=headers)

        if response.status_code in [200, 201]:
            cart = api.get('/api/cart', headers=headers).json()

            if len(cart.get('items', [])) > 1:
                pytest.fail("VULNERABLE: Array parameter injection added multiple items")


class TestAPIVersioning:
    """Tests for API versioning security issues"""

    def test_deprecated_api_versions(self, api, valid_user):
        """
        Test: Access to deprecated/insecure API versions
        """
        versions = ['/v1', '/v2', '/api/v1', '/api/v2', '']

        for version in versions:
            # Try to access potentially vulnerable old endpoints
            endpoints = [
                f'{version}/users',
                f'{version}/admin',
                f'{version}/debug',
                f'{version}/internal',
            ]

            for endpoint in endpoints:
                response = api.get(endpoint)

                if response.status_code == 200:
                    data = response.json() if response.text else {}

                    if 'users' in str(data) or 'admin' in str(data):
                        pytest.fail(f"VULNERABLE: Deprecated endpoint accessible: {endpoint}")

    def test_version_header_manipulation(self, api):
        """
        Test: API version manipulation via headers
        """
        version_headers = [
            {'API-Version': 'v1'},
            {'API-Version': '1.0'},
            {'Accept-Version': 'v1'},
            {'X-API-Version': 'legacy'},
        ]

        for headers in version_headers:
            response = api.get('/api/products', headers=headers)

            # Check if different version returned different/more data
            normal_resp = api.get('/api/products')

            if response.status_code == 200 and normal_resp.status_code == 200:
                if len(response.text) > len(normal_resp.text) * 1.5:
                    pytest.fail(f"VULNERABLE: Version header exposes more data: {headers}")
