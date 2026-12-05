"""
Shared fixtures.

The suite starts its own copy of the vulnerable API (fresh in-memory SQLite,
minimal environment) on a free port, so every run begins from the same state.
Set API_URL to point the suite at an already running instance instead.
"""
import os
import socket
import subprocess
import time
import uuid
from pathlib import Path

import jwt
import pytest
import requests

ROOT = Path(__file__).resolve().parent.parent

# Seed data from api/src/index.js
ADMIN = {"id": 1, "username": "admin", "password": "admin123", "credit_card": "4111111111111111"}
USER1 = {"id": 2, "username": "user1", "password": "password123", "credit_card": "4222222222222222"}
USER2 = {"id": 3, "username": "user2", "password": "password456", "credit_card": "4333333333333333"}

# The API signs tokens with this deliberately weak secret (documented in README).
KNOWN_WEAK_SECRET = "secret123"
COMMON_SECRETS = ["secret", "password", "123456", "changeme", "jwt_secret", "secret123", "admin"]


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_healthy(base_url, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if requests.get(f"{base_url}/health", timeout=1).status_code == 200:
                return
        except requests.ConnectionError:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"API did not become healthy at {base_url}")


@pytest.fixture(scope="session")
def base_url():
    external = os.getenv("API_URL")
    if external:
        _wait_healthy(external)
        yield external.rstrip("/")
        return

    port = _free_port()
    # Minimal environment: /api/debug dumps process.env, so never hand it the caller's variables.
    env = {"PATH": os.environ.get("PATH", ""), "PORT": str(port)}
    proc = subprocess.Popen(
        ["node", "api/src/index.js"], cwd=ROOT, env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}"
    try:
        _wait_healthy(url)
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=5)


class ApiClient:
    def __init__(self, base_url):
        self.base_url = base_url
        self.session = requests.Session()

    def request(self, method, path, **kwargs):
        kwargs.setdefault("timeout", 5)
        return self.session.request(method, f"{self.base_url}{path}", **kwargs)

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, **kw):
        return self.request("POST", path, **kw)

    def put(self, path, **kw):
        return self.request("PUT", path, **kw)

    def login(self, username, password):
        """Log in and return the response JSON. Fails the test (never skips) if login breaks."""
        r = self.post("/api/login", json={"username": username, "password": password})
        assert r.status_code == 200, f"setup: login as {username!r} failed: {r.status_code} {r.text}"
        return r.json()

    def register(self, password="Str0ng!Passw0rd", email=None, username=None):
        """Register a throwaway user and return (id, username, password)."""
        username = username or f"u_{uuid.uuid4().hex[:8]}"
        r = self.post("/api/register", json={"username": username, "password": password,
                                             "email": email or f"{username}@test.local"})
        assert r.status_code == 201, f"setup: register failed: {r.status_code} {r.text}"
        return r.json()["id"], username, password


@pytest.fixture
def api(base_url):
    return ApiClient(base_url)


@pytest.fixture
def user_token(api):
    return api.login(USER1["username"], USER1["password"])["token"]


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def forge(claims, secret=KNOWN_WEAK_SECRET, alg="HS256"):
    return jwt.encode(claims, secret, algorithm=alg)
