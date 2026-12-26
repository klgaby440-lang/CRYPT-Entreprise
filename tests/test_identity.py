import importlib
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

# Test server uses an isolated in-memory SQLite database.
os.environ.setdefault("APP_ENV", "development")
os.environ.setdefault("CRYPT_JWT_SECRET", "test-secret-with-more-than-thirty-two-characters")
os.environ.setdefault("CRYPT_ADMIN_TOKEN", "test-admin-token-that-is-long-enough-32chars")
os.environ.setdefault("CRYPT_ISSUER", "https://crypt.test")
import main as crypt_main


def make_client():
    test_engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    crypt_main.Base.metadata.create_all(test_engine)
    test_session = sessionmaker(bind=test_engine, autoflush=False, expire_on_commit=False)
    crypt_main.engine = test_engine
    crypt_main.SessionLocal = test_session
    return TestClient(crypt_main.app)


def register_and_verify(client, *, name, email, phone, password="A-secure-password-123"):
    result = client.post("/api/v1/auth/register", json={
        "full_name": name, "email": email, "phone": phone,
        "password": password, "country": "RDC", "preferred_currency": "CDF",
    })
    assert result.status_code == 201, result.text
    body = result.json()
    assert body["verification_mode"] == "temporary_code"
    assert body["verification_email_sent"] is False
    crypt_id = body["account"]["crypt_id"]
    assert len(crypt_id) == 19 and crypt_id.startswith("INK_")
    wrong_code = client.post("/api/v1/auth/verify-email", json={"email": email, "code": "0000"})
    assert wrong_code.status_code == 400
    verified = client.post("/api/v1/auth/verify-email", json={
        "email": email, "code": "1969",
    })
    assert verified.status_code == 200, verified.text
    login = client.post("/api/v1/auth/login", json={"identifier": crypt_id, "password": password})
    assert login.status_code == 200, login.text
    return crypt_id


def test_register_verify_and_login_with_crypt_id():
    client = make_client()
    crypt_id = register_and_verify(client, name="Alice Test", email="alice@example.test", phone="+243810000001")
    me = client.get("/api/v1/me")
    assert me.status_code == 200
    assert me.json()["account"]["crypt_id"] == crypt_id
    client.close()


def test_app_account_can_be_linked_to_only_one_crypt_account():
    client = make_client()
    first_id = register_and_verify(client, name="Alice Test", email="alice@example.test", phone="+243810000002")
    # Add a confidential application through the protected admin endpoint.
    created = client.post("/api/v1/admin/apps", headers={"X-CRYPT-ADMIN-TOKEN": os.environ["CRYPT_ADMIN_TOKEN"]}, json={
        "client_id": "manageink", "name": "ManageInk",
        "redirect_uris": ["https://manageink.example/auth/crypt/callback"],
        "confidential": True, "allow_auto_provision": False,
    })
    assert created.status_code == 201, created.text
    secret = created.json()["client_secret"]
    headers = {"X-CRYPT-APP-ID": "manageink", "X-CRYPT-APP-SECRET": secret}
    challenge = client.post("/api/v1/integrations/link-challenges", headers=headers, json={
        "external_account_id": "local-user-123", "display_name": "Alice in ManageInk",
    })
    assert challenge.status_code == 201, challenge.text
    claim = client.post("/api/v1/links/claim", json={"code": challenge.json()["code"]})
    assert claim.status_code == 200, claim.text
    assert client.get("/api/v1/links").json()["links"][0]["client_id"] == "manageink"
    # Register a second CRYPT identity and try to claim a new code for the same local account.
    client.post("/api/v1/auth/logout")
    register_and_verify(client, name="Bob Test", email="bob@example.test", phone="+243810000003")
    duplicate = client.post("/api/v1/integrations/link-challenges", headers=headers, json={
        "external_account_id": "local-user-123", "display_name": "Alice in ManageInk",
    })
    assert duplicate.status_code == 201, duplicate.text
    rejected = client.post("/api/v1/links/claim", json={"code": duplicate.json()["code"]})
    assert rejected.status_code == 409, rejected.text
    client.close()


def test_link_code_is_single_use():
    client = make_client()
    register_and_verify(client, name="Alice Test", email="alice@example.test", phone="+243810000004")
    created = client.post("/api/v1/admin/apps", headers={"X-CRYPT-ADMIN-TOKEN": os.environ["CRYPT_ADMIN_TOKEN"]}, json={
        "client_id": "think", "name": "Think", "redirect_uris": [], "confidential": True,
    })
    assert created.status_code == 201
    headers = {"X-CRYPT-APP-ID": "think", "X-CRYPT-APP-SECRET": created.json()["client_secret"]}
    challenge = client.post("/api/v1/integrations/link-challenges", headers=headers, json={"external_account_id": "think-user-1"})
    code = challenge.json()["code"]
    assert client.post("/api/v1/links/claim", json={"code": code}).status_code == 200
    assert client.post("/api/v1/links/claim", json={"code": code}).status_code == 400
    client.close()


def test_oidc_authorization_code_pkce_flow():
    import base64
    import hashlib
    from urllib.parse import urlsplit, parse_qs

    client = make_client()
    crypt_id = register_and_verify(client, name="Carol Test", email="carol@example.test", phone="+243810000005")
    created = client.post("/api/v1/admin/apps", headers={"X-CRYPT-ADMIN-TOKEN": os.environ["CRYPT_ADMIN_TOKEN"]}, json={
        "client_id": "sample-app", "name": "Sample App",
        "redirect_uris": ["https://sample.example/callback"], "confidential": True,
        "allow_auto_provision": True,
    })
    assert created.status_code == 201, created.text
    secret = created.json()["client_secret"]
    verifier = "a" * 43
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    response = client.get("/oauth/authorize", params={
        "client_id": "sample-app",
        "redirect_uri": "https://sample.example/callback",
        "response_type": "code",
        "state": "state-123",
        "nonce": "nonce-123",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "scope": "openid profile email crypt_id linked_accounts",
    }, follow_redirects=False)
    assert response.status_code == 303
    callback = urlsplit(response.headers["location"])
    query = parse_qs(callback.query)
    assert query["state"] == ["state-123"]
    token = client.post("/oauth/token", json={
        "grant_type": "authorization_code", "code": query["code"][0],
        "client_id": "sample-app", "client_secret": secret,
        "redirect_uri": "https://sample.example/callback", "code_verifier": verifier,
    })
    assert token.status_code == 200, token.text
    id_claims = crypt_main.verify_token(token.json()["id_token"], audience="sample-app")
    assert id_claims["sub"] == crypt_id
    assert id_claims["nonce"] == "nonce-123"
    introspection = client.post("/oauth/introspect", headers={
        "X-CRYPT-APP-ID": "sample-app", "X-CRYPT-APP-SECRET": secret,
    }, json={"token": token.json()["access_token"]})
    assert introspection.status_code == 200, introspection.text
    assert introspection.json()["active"] is True
    assert introspection.json()["sub"] == crypt_id
    client.close()



def test_auto_provision_link_requires_app_permission_and_client_bound_token():
    client = make_client()
    crypt_id = register_and_verify(client, name="Dana Test", email="dana@example.test", phone="+243810000006")
    created = client.post("/api/v1/admin/apps", headers={"X-CRYPT-ADMIN-TOKEN": os.environ["CRYPT_ADMIN_TOKEN"]}, json={
        "client_id": "manageink", "name": "ManageInk",
        "redirect_uris": ["https://manageink.example/auth/crypt/callback"],
        "confidential": True, "allow_auto_provision": True,
    })
    assert created.status_code == 201, created.text
    with crypt_main.SessionLocal() as db:
        model = db.query(crypt_main.CryptAccount).filter_by(crypt_id=crypt_id).first()
        token = crypt_main.issue_token(model, audience="manageink", token_type="access")
    headers = {
        "X-CRYPT-APP-ID": "manageink",
        "X-CRYPT-APP-SECRET": created.json()["client_secret"],
        "Authorization": "Bearer " + token,
    }
    body = {"crypt_id": crypt_id, "external_account_id": "mi-user-456", "display_name": "Dana in ManageInk"}
    linked = client.post("/api/v1/integrations/auto-link", headers=headers, json=body)
    assert linked.status_code == 201, linked.text
    assert linked.json()["status"] == "linked"
    repeated = client.post("/api/v1/integrations/auto-link", headers=headers, json=body)
    assert repeated.status_code == 201, repeated.text
    assert repeated.json()["status"] == "already_linked"
    assert client.get("/api/v1/links").json()["links"][0]["external_account_id"] == "mi-user-456"
    client.close()


def test_unverified_phone_cannot_be_used_to_sign_in():
    client = make_client()
    client.post("/api/v1/auth/register", json={
        "full_name": "Erin Test", "email": "erin@example.test", "phone": "+243810000007",
        "password": "A-secure-password-123", "country": "RDC", "preferred_currency": "CDF",
    })
    failed = client.post("/api/v1/auth/login", json={
        "identifier": "+243810000007", "password": "A-secure-password-123",
    })
    assert failed.status_code == 401
    client.close()


def test_noop_wake_endpoint_does_not_require_database():
    from fastapi.testclient import TestClient
    import main

    with TestClient(main.app) as client:
        response = client.get("/api/wake")
        assert response.status_code == 204



def test_crypt_console_directory_returns_master_accounts_and_verified_product_links(monkeypatch):
    client = make_client()
    monkeypatch.setenv("CRYPT_CONSOLE_SERVICE_TOKEN", "console-service-secret-" + ("x" * 40))
    crypt_id = register_and_verify(
        client, name="Directory User", email="directory@example.test", phone="+243810000008"
    )
    created = client.post(
        "/api/v1/admin/apps",
        headers={"X-CRYPT-ADMIN-TOKEN": os.environ["CRYPT_ADMIN_TOKEN"]},
        json={
            "client_id": "manageink",
            "name": "ManageInk",
            "redirect_uris": ["https://manageink.example/auth/crypt/callback"],
            "confidential": True,
            "allow_auto_provision": False,
        },
    )
    assert created.status_code == 201, created.text
    app_headers = {
        "X-CRYPT-APP-ID": "manageink",
        "X-CRYPT-APP-SECRET": created.json()["client_secret"],
    }
    challenge = client.post(
        "/api/v1/integrations/link-challenges",
        headers=app_headers,
        json={"external_account_id": "store-admin-42", "display_name": "ManageInk owner"},
    )
    assert challenge.status_code == 201, challenge.text
    claimed = client.post("/api/v1/links/claim", json={"code": challenge.json()["code"]})
    assert claimed.status_code == 200, claimed.text

    response = client.get(
        "/api/v1/internal/crypt-console/accounts?query=Directory%20User",
        headers={"X-CRYPT-CONSOLE-TOKEN": os.environ["CRYPT_CONSOLE_SERVICE_TOKEN"]},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["data"][0]["crypt_id"] == crypt_id
    assert payload["data"][0]["linked_accounts"][0]["app_name"] == "ManageInk"
    assert payload["data"][0]["linked_accounts"][0]["external_account_id"] == "store-admin-42"
    assert "password_hash" not in payload["data"][0]
    assert "phone" not in payload["data"][0]
    client.close()


def test_crypt_console_directory_fails_closed_without_service_secret(monkeypatch):
    client = make_client()
    monkeypatch.delenv("CRYPT_CONSOLE_SERVICE_TOKEN", raising=False)
    response = client.get(
        "/api/v1/internal/crypt-console/accounts",
        headers={"X-CRYPT-CONSOLE-TOKEN": "anything"},
    )
    assert response.status_code == 503
    client.close()



def test_command_center_is_served_from_the_production_identity_origin_without_cache():
    client = make_client()
    response = client.get("/console/")
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store, private, max-age=0"
    assert response.headers["x-robots-tag"] == "noindex, nofollow"
    assert 'id="globalSearchInput"' in response.text
    assert "Fiche INK 360°" in response.text

    logo = client.get("/console/crypt-logo.svg")
    assert logo.status_code == 200
    assert "image/svg+xml" in logo.headers["content-type"]
    assert "<svg" in logo.text
    client.close()
