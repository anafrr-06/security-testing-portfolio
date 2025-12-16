"""
Security Testing Configuration and Fixtures
"""
import pytest
import requests
import os

BASE_URL = os.getenv('API_URL', 'http://localhost:3200')


@pytest.fixture
def api():
    """HTTP client for the vulnerable API"""
    class SecurityTestClient:
        def __init__(self, base_url):
            self.base_url = base_url
            self.session = requests.Session()

        def get(self, endpoint, **kwargs):
            return self.session.get(f'{self.base_url}{endpoint}', **kwargs)

        def post(self, endpoint, **kwargs):
            return self.session.post(f'{self.base_url}{endpoint}', **kwargs)

        def put(self, endpoint, **kwargs):
            return self.session.put(f'{self.base_url}{endpoint}', **kwargs)

        def delete(self, endpoint, **kwargs):
            return self.session.delete(f'{self.base_url}{endpoint}', **kwargs)

        def login(self, username, password):
            """Helper to login and get token"""
            response = self.post('/api/login', json={
                'username': username,
                'password': password
            })
            if response.status_code == 200:
                return response.json().get('token')
            return None

    return SecurityTestClient(BASE_URL)


@pytest.fixture
def valid_user():
    """Valid test user credentials"""
    return {'username': 'user1', 'password': 'password123'}


@pytest.fixture
def admin_user():
    """Admin user credentials"""
    return {'username': 'admin', 'password': 'admin123'}


@pytest.fixture
def sql_injection_payloads():
    """Common SQL injection payloads"""
    return [
        "' OR '1'='1",
        "' OR '1'='1' --",
        "' OR '1'='1' /*",
        "admin'--",
        "' UNION SELECT * FROM users --",
        "'; DROP TABLE users; --",
        "1' OR '1' = '1",
        "' OR 1=1 --",
    ]


@pytest.fixture
def xss_payloads():
    """Common XSS payloads"""
    return [
        "<script>alert('XSS')</script>",
        "<img src=x onerror=alert('XSS')>",
        "<svg onload=alert('XSS')>",
        "javascript:alert('XSS')",
        "<body onload=alert('XSS')>",
        "'\"><script>alert('XSS')</script>",
    ]
