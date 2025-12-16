"""
JWT Security Tests

Advanced tests for JWT implementation vulnerabilities including:
- Algorithm confusion attacks
- Token manipulation
- Signature bypass techniques
- Claim tampering
"""
import pytest
import jwt
import json
import base64
import hmac
import hashlib


class TestJWTAlgorithmAttacks:
    """Tests for JWT algorithm-related vulnerabilities"""

    def test_algorithm_none_attack(self, api, valid_user):
        """
        Test: Algorithm 'none' attack
        Vulnerability: Server accepts unsigned tokens
        """
        # Get valid token first
        login_resp = api.post('/api/login', json=valid_user)
        if login_resp.status_code != 200:
            pytest.skip("Cannot login to get token")

        token = login_resp.json().get('token')
        decoded = jwt.decode(token, options={"verify_signature": False})

        # Create token with 'none' algorithm
        header = {"alg": "none", "typ": "JWT"}
        header_b64 = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b'=').decode()
        payload_b64 = base64.urlsafe_b64encode(json.dumps(decoded).encode()).rstrip(b'=').decode()
        malicious_token = f"{header_b64}.{payload_b64}."

        response = api.get('/api/secure/profile', headers={
            'Authorization': f'Bearer {malicious_token}'
        })

        if response.status_code == 200:
            pytest.fail("VULNERABLE: JWT accepts 'none' algorithm")

    def test_algorithm_confusion_hs256_to_rs256(self, api, valid_user):
        """
        Test: Algorithm confusion attack (RS256 -> HS256)
        Vulnerability: Using public key as HMAC secret
        """
        login_resp = api.post('/api/login', json=valid_user)
        if login_resp.status_code != 200:
            pytest.skip("Cannot login")

        token = login_resp.json().get('token')

        # Try to decode and re-sign with different algorithm
        try:
            decoded = jwt.decode(token, options={"verify_signature": False})

            # Attempt to sign with HS256 using empty/common keys
            weak_keys = ['', 'secret', 'key', 'public', 'private']

            for key in weak_keys:
                try:
                    malicious_token = jwt.encode(decoded, key, algorithm='HS256')
                    response = api.get('/api/secure/profile', headers={
                        'Authorization': f'Bearer {malicious_token}'
                    })

                    if response.status_code == 200:
                        pytest.fail(f"VULNERABLE: Algorithm confusion with key: '{key}'")
                except Exception:
                    continue
        except Exception:
            pass

    def test_jwk_injection(self, api, valid_user):
        """
        Test: JWK header injection attack
        Vulnerability: Server uses attacker-provided key in JWT header
        """
        login_resp = api.post('/api/login', json=valid_user)
        if login_resp.status_code != 200:
            pytest.skip("Cannot login")

        token = login_resp.json().get('token')
        decoded = jwt.decode(token, options={"verify_signature": False})

        # Create JWT with embedded JWK
        # In a real attack, this would contain attacker's public key
        header = {
            "alg": "HS256",
            "typ": "JWT",
            "jwk": {
                "kty": "oct",
                "k": base64.urlsafe_b64encode(b"attacker-secret").decode()
            }
        }

        header_b64 = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b'=').decode()
        payload_b64 = base64.urlsafe_b64encode(json.dumps(decoded).encode()).rstrip(b'=').decode()

        signature = hmac.new(b"attacker-secret", f"{header_b64}.{payload_b64}".encode(), hashlib.sha256).digest()
        sig_b64 = base64.urlsafe_b64encode(signature).rstrip(b'=').decode()

        malicious_token = f"{header_b64}.{payload_b64}.{sig_b64}"

        response = api.get('/api/secure/profile', headers={
            'Authorization': f'Bearer {malicious_token}'
        })

        if response.status_code == 200:
            pytest.fail("VULNERABLE: JWK header injection accepted")


class TestJWTClaimTampering:
    """Tests for JWT claim manipulation"""

    def test_role_escalation_via_claim(self, api, valid_user):
        """
        Test: Privilege escalation by modifying role claim
        """
        login_resp = api.post('/api/login', json=valid_user)
        if login_resp.status_code != 200:
            pytest.skip("Cannot login")

        token = login_resp.json().get('token')
        decoded = jwt.decode(token, options={"verify_signature": False})

        # Modify role to admin
        decoded['role'] = 'admin'

        # Try common weak secrets
        weak_secrets = ['secret', 'secret123', 'password', '123456', 'key']

        for secret in weak_secrets:
            try:
                tampered_token = jwt.encode(decoded, secret, algorithm='HS256')
                response = api.get('/api/secure/profile', headers={
                    'Authorization': f'Bearer {tampered_token}'
                })

                if response.status_code == 200:
                    data = response.json()
                    if data.get('role') == 'admin':
                        pytest.fail(f"VULNERABLE: Role escalation with secret '{secret}'")
            except Exception:
                continue

    def test_user_id_tampering(self, api, valid_user):
        """
        Test: Accessing other users by tampering user ID in token
        """
        login_resp = api.post('/api/login', json=valid_user)
        if login_resp.status_code != 200:
            pytest.skip("Cannot login")

        token = login_resp.json().get('token')
        decoded = jwt.decode(token, options={"verify_signature": False})
        original_id = decoded.get('id') or decoded.get('user_id') or decoded.get('sub')

        # Try to access another user
        decoded['id'] = '1'  # Admin is usually ID 1
        decoded['user_id'] = '1'
        decoded['sub'] = '1'

        weak_secrets = ['secret', 'secret123']

        for secret in weak_secrets:
            try:
                tampered_token = jwt.encode(decoded, secret, algorithm='HS256')
                response = api.get('/api/secure/profile', headers={
                    'Authorization': f'Bearer {tampered_token}'
                })

                if response.status_code == 200:
                    data = response.json()
                    if str(data.get('id')) != str(original_id):
                        pytest.fail("VULNERABLE: User ID tampering in JWT")
            except Exception:
                continue

    def test_expiration_bypass(self, api, valid_user):
        """
        Test: Bypass token expiration
        """
        login_resp = api.post('/api/login', json=valid_user)
        if login_resp.status_code != 200:
            pytest.skip("Cannot login")

        token = login_resp.json().get('token')
        decoded = jwt.decode(token, options={"verify_signature": False})

        # Set expiration far in the future
        import time
        decoded['exp'] = int(time.time()) + 86400 * 365 * 10  # 10 years

        # Also try removing expiration
        decoded_no_exp = decoded.copy()
        decoded_no_exp.pop('exp', None)

        weak_secrets = ['secret', 'secret123']

        for secret in weak_secrets:
            try:
                # Test extended expiration
                tampered_token = jwt.encode(decoded, secret, algorithm='HS256')
                response = api.get('/api/secure/profile', headers={
                    'Authorization': f'Bearer {tampered_token}'
                })

                if response.status_code == 200:
                    pytest.fail(f"VULNERABLE: Extended expiration accepted with secret '{secret}'")

                # Test no expiration
                no_exp_token = jwt.encode(decoded_no_exp, secret, algorithm='HS256')
                response = api.get('/api/secure/profile', headers={
                    'Authorization': f'Bearer {no_exp_token}'
                })

                if response.status_code == 200:
                    pytest.fail(f"VULNERABLE: Token without expiration accepted")
            except Exception:
                continue


class TestJWTSignatureBypass:
    """Tests for JWT signature verification bypass"""

    def test_signature_stripping(self, api, valid_user):
        """
        Test: Remove signature from JWT
        """
        login_resp = api.post('/api/login', json=valid_user)
        if login_resp.status_code != 200:
            pytest.skip("Cannot login")

        token = login_resp.json().get('token')
        parts = token.split('.')

        if len(parts) == 3:
            # Remove signature
            stripped_token = f"{parts[0]}.{parts[1]}."

            response = api.get('/api/secure/profile', headers={
                'Authorization': f'Bearer {stripped_token}'
            })

            if response.status_code == 200:
                pytest.fail("VULNERABLE: JWT accepted without signature")

    def test_empty_signature(self, api, valid_user):
        """
        Test: Empty signature in JWT
        """
        login_resp = api.post('/api/login', json=valid_user)
        if login_resp.status_code != 200:
            pytest.skip("Cannot login")

        token = login_resp.json().get('token')
        parts = token.split('.')

        if len(parts) == 3:
            # Empty signature
            empty_sig_token = f"{parts[0]}.{parts[1]}.e30"  # e30 = base64({})

            response = api.get('/api/secure/profile', headers={
                'Authorization': f'Bearer {empty_sig_token}'
            })

            if response.status_code == 200:
                pytest.fail("VULNERABLE: JWT accepted with empty signature")

    def test_null_signature_bytes(self, api, valid_user):
        """
        Test: Null bytes in signature
        """
        login_resp = api.post('/api/login', json=valid_user)
        if login_resp.status_code != 200:
            pytest.skip("Cannot login")

        token = login_resp.json().get('token')
        decoded = jwt.decode(token, options={"verify_signature": False})

        header = {"alg": "HS256", "typ": "JWT"}
        header_b64 = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b'=').decode()
        payload_b64 = base64.urlsafe_b64encode(json.dumps(decoded).encode()).rstrip(b'=').decode()

        # Null byte signature
        null_sig = base64.urlsafe_b64encode(b'\x00' * 32).rstrip(b'=').decode()
        null_token = f"{header_b64}.{payload_b64}.{null_sig}"

        response = api.get('/api/secure/profile', headers={
            'Authorization': f'Bearer {null_token}'
        })

        if response.status_code == 200:
            pytest.fail("VULNERABLE: JWT accepted with null signature")


class TestJWTKeyConfusion:
    """Tests for JWT key confusion vulnerabilities"""

    def test_kid_injection(self, api, valid_user):
        """
        Test: Key ID (kid) injection for path traversal or SQL injection
        """
        login_resp = api.post('/api/login', json=valid_user)
        if login_resp.status_code != 200:
            pytest.skip("Cannot login")

        token = login_resp.json().get('token')
        decoded = jwt.decode(token, options={"verify_signature": False})

        # KID injection payloads
        kid_payloads = [
            "../../../../../../etc/passwd",
            "' UNION SELECT 'secret' --",
            "/dev/null",
            "|cat /etc/passwd",
        ]

        for kid in kid_payloads:
            header = {"alg": "HS256", "typ": "JWT", "kid": kid}
            header_b64 = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b'=').decode()
            payload_b64 = base64.urlsafe_b64encode(json.dumps(decoded).encode()).rstrip(b'=').decode()

            # Sign with content of /dev/null or empty (for path traversal)
            signature = hmac.new(b"", f"{header_b64}.{payload_b64}".encode(), hashlib.sha256).digest()
            sig_b64 = base64.urlsafe_b64encode(signature).rstrip(b'=').decode()

            malicious_token = f"{header_b64}.{payload_b64}.{sig_b64}"

            response = api.get('/api/secure/profile', headers={
                'Authorization': f'Bearer {malicious_token}'
            })

            if response.status_code == 200:
                pytest.fail(f"VULNERABLE: KID injection with: {kid[:20]}...")
