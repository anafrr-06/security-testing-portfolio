"""
A02:2021 Cryptographic Failures and A05:2021 Security Misconfiguration —
sensitive data in responses, plaintext passwords, information disclosure,
missing security headers.

Each test asserts that the exposure is present.
"""
import pytest

from conftest import USER1, USER2

pytestmark = pytest.mark.vulnerable


class TestSensitiveDataInResponses:
    def test_login_response_contains_full_card_number(self, api):
        body = api.login(USER1["username"], USER1["password"])
        assert body["user"]["credit_card"] == USER1["credit_card"]

    def test_user_endpoint_returns_plaintext_password(self, api):
        """Also proves passwords are stored unhashed."""
        r = api.get(f"/api/users/{USER2['id']}")
        assert r.json()["password"] == USER2["password"]

    def test_registered_password_is_stored_as_given(self, api):
        user_id, _, password = api.register(password="MyS3cret!")
        assert api.get(f"/api/users/{user_id}").json()["password"] == password


class TestInformationDisclosure:
    def test_malformed_json_returns_stack_trace(self, api):
        r = api.post("/api/login", data="{bad", headers={"Content-Type": "application/json"})
        assert r.status_code == 500
        assert "stack" in r.json() and "at " in r.json()["stack"]

    def test_debug_endpoint_dumps_environment(self, api):
        body = api.get("/api/debug").json()
        assert isinstance(body["env"], dict)
        assert body["platform"] and body["nodeVersion"].startswith("v")

    def test_framework_disclosed_in_x_powered_by(self, api):
        assert api.get("/health").headers.get("X-Powered-By") == "Express"


class TestMissingSecurityHeaders:
    @pytest.mark.parametrize("header", [
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Strict-Transport-Security",
    ])
    def test_header_absent(self, api, header):
        assert header not in api.get("/health").headers

    def test_responses_with_card_data_are_cacheable(self, api):
        r = api.post("/api/login", json={"username": USER1["username"], "password": USER1["password"]})
        assert "no-store" not in r.headers.get("Cache-Control", "")
