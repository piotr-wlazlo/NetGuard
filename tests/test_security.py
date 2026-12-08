"""Uwierzytelnianie, autoryzacja, ochrona przed nadużyciami i logi."""
import logging

import pytest

from netguard.api.auth import User, authenticate, issue_token, read_token
from netguard.api.main import app
from netguard.api.protection import RateLimiter

LOGIN = "/api/v1/auth/login"
CONFIG = "/api/v1/detection/config"


def bearer(role):
    return {"Authorization": f"Bearer {issue_token(User(role, role))[0]}"}


@pytest.fixture
def anonymous(client):
    client.headers.pop("Authorization")
    return client


@pytest.mark.parametrize("method, url", [
    ("get", "/api/v1/alerts"), ("get", "/api/v1/alerts/1"), ("put", "/api/v1/alerts/1/status"),
    ("delete", "/api/v1/alerts/1"), ("get", CONFIG), ("put", CONFIG), ("get", "/api/v1/detection/types"),
    ("post", "/api/v1/detection/reset"), ("post", "/api/v1/analysis/flows"), ("post", "/api/v1/analysis/pcap"),
    ("get", "/api/v1/analysis/pcap/x"), ("get", "/api/v1/auth/me"),
])
def test_every_api_endpoint_requires_login(anonymous, method, url):
    assert getattr(anonymous, method)(url).status_code == 401


def test_upload_without_login_is_refused_before_the_file_is_read(anonymous, monkeypatch):
    from netguard.api.routers import analysis

    monkeypatch.setattr(analysis, "save_upload", lambda source: pytest.fail("plik nie powinien być czytany"))

    response = anonymous.post("/api/v1/analysis/pcap", files={"file": ("a.pcap", b"x" * 1000)})

    assert response.status_code == 401


def test_health_is_public(anonymous):
    assert anonymous.get("/health").status_code == 200


def test_login_returns_token_that_opens_the_api(anonymous):
    response = anonymous.post(LOGIN, json={"username": "operator", "password": "netguard-operator"})

    assert response.status_code == 200
    body = response.json()
    assert body["role"] == "operator"
    me = anonymous.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {body['token']}"})
    assert me.json() == {"username": "operator", "role": "operator"}


@pytest.mark.parametrize("username, password", [
    ("admin", "zle"), ("operator", "netguard-admin"), ("ktos", "netguard-admin"), ("admin", "zażółć"),
])
def test_wrong_credentials_are_rejected(anonymous, username, password):
    assert anonymous.post(LOGIN, json={"username": username, "password": password}).status_code == 401


def test_password_comes_from_environment(monkeypatch):
    monkeypatch.setenv("NETGUARD_ADMIN_PASSWORD", "inne-haslo")

    assert authenticate("admin", "netguard-admin") is None
    assert authenticate("admin", "inne-haslo") == User("admin", "admin")


def test_forged_and_expired_tokens_are_rejected():
    token, _ = issue_token(User("operator", "operator"))
    payload, signature = token.split(".")
    admin_payload = issue_token(User("admin", "admin"))[0].split(".")[0]

    assert read_token(token) == User("operator", "operator")
    assert read_token(f"{admin_payload}.{signature}") is None  # podmieniona rola
    assert read_token(payload) is None
    assert read_token("śmieci.śmieci") is None
    assert read_token(issue_token(User("admin", "admin"), ttl_seconds=-1)[0]) is None


@pytest.mark.parametrize("method, url, body", [
    ("put", CONFIG, {"common": {"batch_size": 10}}),
    ("post", "/api/v1/detection/reset", None),
    ("delete", "/api/v1/alerts/1", None),
])
def test_operator_cannot_do_admin_operations(client, method, url, body):
    kwargs = {"headers": bearer("operator")}
    if body:
        kwargs["json"] = body

    assert getattr(client, method)(url, **kwargs).status_code == 403


def test_operator_can_read_and_analyze(client):
    assert client.get(CONFIG, headers=bearer("operator")).status_code == 200
    assert client.get("/api/v1/alerts", headers=bearer("operator")).status_code == 200


def test_password_guessing_is_rate_limited(anonymous):
    attempt = {"username": "admin", "password": "zle"}
    codes = [anonymous.post(LOGIN, json=attempt).status_code for _ in range(11)]

    assert codes == [401] * 10 + [429]
    blocked = anonymous.post(LOGIN, json={"username": "admin", "password": "netguard-admin"})
    assert blocked.status_code == 429 and int(blocked.headers["Retry-After"]) >= 1


def test_api_requests_are_rate_limited(client):
    app.state.limiter = RateLimiter(per_minute=60, burst=3)

    assert [client.get("/api/v1/alerts").status_code for _ in range(4)] == [200, 200, 200, 429]
    assert client.get("/health").status_code == 200


def test_huge_request_body_is_rejected(client):
    response = client.post("/api/v1/analysis/flows", content=b"x" * (10 * 1024 * 1024 + 1),
                           headers={"Content-Type": "application/json"})

    assert response.status_code == 413


def test_requests_and_security_events_are_logged(client, caplog):
    caplog.set_level(logging.INFO, logger="netguard")

    response = client.put(CONFIG, json={"common": {"batch_size": 10}}, headers={"X-Request-ID": "trace-123"})
    client.post(LOGIN, json={"username": "admin", "password": "zle"})

    assert response.headers["X-Request-ID"] == "trace-123"
    messages = [record.getMessage() for record in caplog.records]
    assert any(m.startswith("detection config changed") for m in messages)
    assert any("PUT /api/v1/detection/config -> 200" in m and "user=admin" in m for m in messages)
    assert any(m.startswith("login failed") for m in messages)
    assert not any("zle" in m or "netguard-admin" in m for m in messages)  # haseł nie logujemy
