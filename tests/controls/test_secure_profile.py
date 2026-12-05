"""
Controls: GET /api/secure/profile is the one endpoint written correctly
(token required, HS256 enforced, minimal fields). These tests assert that
common JWT attacks are REJECTED, so the suite also proves it can tell a
defended endpoint from a vulnerable one.
"""
import base64
import json
import time

import jwt
import pytest

from conftest import USER1, bearer, forge

pytestmark = pytest.mark.control


def b64(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


@pytest.fixture
def claims(user_token):
    return jwt.decode(user_token, options={"verify_signature": False})


def test_valid_token_returns_only_non_sensitive_fields(api, user_token):
    r = api.get("/api/secure/profile", headers=bearer(user_token))
    assert r.status_code == 200
    assert set(r.json()) == {"id", "username", "email", "role"}
    assert r.json()["username"] == USER1["username"]


def test_missing_token_is_rejected(api):
    assert api.get("/api/secure/profile").status_code == 401


def test_token_in_query_string_is_ignored(api, user_token):
    assert api.get("/api/secure/profile", params={"token": user_token}).status_code == 401


def test_alg_none_token_is_rejected(api, claims):
    token = f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64({**claims, 'role': 'admin'})}."
    assert api.get("/api/secure/profile", headers=bearer(token)).status_code == 401


def test_token_signed_with_wrong_secret_is_rejected(api, claims):
    token = forge({**claims, "role": "admin"}, secret="not-the-secret")
    assert api.get("/api/secure/profile", headers=bearer(token)).status_code == 401


def test_tampered_payload_with_original_signature_is_rejected(api, user_token, claims):
    header, _, signature = user_token.split(".")
    tampered = f"{header}.{b64({**claims, 'id': 1})}.{signature}"
    assert api.get("/api/secure/profile", headers=bearer(tampered)).status_code == 401


@pytest.mark.parametrize("signature", ["", "AAAA"])
def test_stripped_or_garbage_signature_is_rejected(api, user_token, signature):
    header, payload, _ = user_token.split(".")
    token = f"{header}.{payload}.{signature}"
    assert api.get("/api/secure/profile", headers=bearer(token)).status_code == 401


def test_expired_token_is_rejected(api, claims):
    past = int(time.time()) - 3600
    token = forge({**claims, "iat": past - 60, "exp": past})
    assert api.get("/api/secure/profile", headers=bearer(token)).status_code == 401


def test_hs512_token_is_rejected_because_algorithm_is_pinned(api, claims):
    token = forge(claims, alg="HS512")
    assert api.get("/api/secure/profile", headers=bearer(token)).status_code == 401
