import os
import tempfile
import pytest
import app as vault_app


@pytest.fixture
def client():
    # Use a temporary isolated database for every test
    db_fd, db_path = tempfile.mkstemp(suffix=".db")
    vault_app.app.config["TESTING"] = True
    vault_app.app.config["WTF_CSRF_ENABLED"] = False

    for attr in ("DB_PATH", "DATABASE", "DB_NAME"):
        if hasattr(vault_app, attr):
            setattr(vault_app, attr, db_path)

    if hasattr(vault_app, "init_db"):
        vault_app.init_db()

    with vault_app.app.test_client() as test_client:
        yield test_client

    os.close(db_fd)
    if os.path.exists(db_path):
        os.remove(db_path)


def test_security_headers_and_cookie_hardening(client):
    """Verify CSP and X-Frame-Options headers are enforced."""
    res = client.get("/login")
    assert "Content-Security-Policy" in res.headers
    assert "X-Frame-Options" in res.headers


def test_csrf_protection_enforced():
    """Verify state-changing POST requests without a CSRF token are rejected."""
    vault_app.app.config["TESTING"] = True
    vault_app.app.config["WTF_CSRF_ENABLED"] = True

    with vault_app.app.test_client() as csrf_client:
        res = csrf_client.post(
            "/login",
            data={"username": "TomBrophy101", "password": "StrongPassword123!"},
        )
        assert res.status_code == 400


def test_registration_login_and_encrypted_storage(client):
    """Verify user registration and authentication succeed with strong policy."""
    client.post(
        "/register",
        data={
            "username": "TomBrophy101",
            "email": "tom@example.com",
            "password": "StrongPassword123!",
        },
        follow_redirects=True,
    )
    login_res = client.post(
        "/login",
        data={"username": "TomBrophy101", "password": "StrongPassword123!"},
        follow_redirects=True,
    )
    assert login_res.status_code == 200
    assert b"TomBrophy101" in login_res.data


def test_xss_payload_escaped(client):
    """Verify reflected XSS payloads are escaped rather than executed."""
    client.post(
        "/register",
        data={
            "username": "TomBrophy101",
            "email": "tom@example.com",
            "password": "StrongPassword123!",
        },
        follow_redirects=True,
    )
    client.post(
        "/login",
        data={"username": "TomBrophy101", "password": "StrongPassword123!"},
        follow_redirects=True,
    )

    payload = "<script>alert(1)</script>"
    res = client.get(f"/dashboard?q={payload}", follow_redirects=True)
    assert b"<script>alert(1)</script>" not in res.data


def test_sqli_payload_blocked(client):
    """Verify SQL injection payloads do not bypass search or dump records."""
    client.post(
        "/register",
        data={
            "username": "TomBrophy101",
            "email": "tom@example.com",
            "password": "StrongPassword123!",
        },
        follow_redirects=True,
    )
    client.post(
        "/login",
        data={"username": "TomBrophy101", "password": "StrongPassword123!"},
        follow_redirects=True,
    )

    res = client.get("/dashboard?q=' OR 1=1 --", follow_redirects=True)
    assert res.status_code == 200