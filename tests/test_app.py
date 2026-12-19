import re

import pytest
from fastapi.testclient import TestClient

from app import main


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("VAULT_PASSWORD", "a-long-test-password")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key-that-is-at-least-32-chars")
    monkeypatch.setenv("VAULT_COOKIE_SECURE", "false")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setattr(main, "PASSWORD_ITERATIONS", 100)
    with TestClient(main.app, follow_redirects=False) as test_client:
        yield test_client


def csrf_from(response):
    return re.search(r'name="csrf" value="([^"]+)"', response.text).group(1)


def sign_in(client):
    login_page = client.get("/login")
    response = client.post(
        "/login",
        data={
            "csrf": csrf_from(login_page),
            "password": "a-long-test-password",
        },
    )
    assert response.status_code == 303
    return client.get("/")


def test_vault_requires_authentication_and_sets_security_headers(client):
    response = client.get("/")
    assert response.status_code == 303
    assert response.headers["location"] == "/login"

    login_page = client.get("/login")
    assert login_page.status_code == 200
    assert login_page.headers["x-content-type-options"] == "nosniff"
    assert "HttpOnly" in login_page.headers["set-cookie"]
    assert "SameSite=strict" in login_page.headers["set-cookie"]


def test_upload_download_and_delete(client):
    home = sign_in(client)
    csrf = csrf_from(home)

    uploaded = client.post(
        "/upload",
        data={"csrf": csrf},
        files={"file": ("../../private.txt", b"private document", "text/plain")},
    )
    assert uploaded.status_code == 303

    home = client.get("/")
    assert "private.txt" in home.text
    document_id = re.search(r'href="/files/([0-9a-f]{32})"', home.text).group(1)
    download = client.get(f"/files/{document_id}")
    assert download.content == b"private document"
    assert download.headers["content-type"] == "application/octet-stream"

    deleted = client.post(
        f"/files/{document_id}/delete", data={"csrf": csrf_from(home)}
    )
    assert deleted.status_code == 303
    assert "No files yet." in client.get("/").text


def test_rejects_upload_without_valid_csrf(client):
    sign_in(client)
    response = client.post(
        "/upload",
        data={"csrf": "forged"},
        files={"file": ("note.txt", b"data", "text/plain")},
    )
    assert response.status_code == 403


def test_login_is_rate_limited(client):
    login_page = client.get("/login")
    csrf = csrf_from(login_page)
    statuses = [
        client.post(
            "/login",
            data={"csrf": csrf, "password": "wrong-password"},
        ).status_code
        for _ in range(5)
    ]
    assert statuses == [401, 401, 401, 401, 429]
    blocked = client.post(
        "/login", data={"csrf": csrf, "password": "a-long-test-password"}
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) > 0


def test_token_tampering_is_rejected():
    token = main.make_token(
        {"csrf": "token", "exp": 9999999999, "purpose": "session"},
        b"secret",
    )
    assert main.read_token(token, b"secret", "session") is not None
    assert main.read_token(token + "x", b"secret", "session") is None


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("../../document.txt", "document.txt"),
        (r"C:\folder\document.txt", "document.txt"),
        ("\r\n", "upload"),
    ],
)
def test_filename_is_sanitized(source, expected):
    assert main.sanitize_filename(source) == expected
