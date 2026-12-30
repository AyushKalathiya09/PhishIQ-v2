"""Quiz, admin charts and Gmail scanning (Google is faked, nothing is sent)."""
import base64
from urllib.parse import parse_qs, urlparse

import pytest

import gmail
from quiz import QUESTIONS
from test_phishiq import client, web  # noqa: F401  (client is a fixture)

EMAIL = (b'From: "SBI Support" <support@sender-host.top>\nTo: me@example.com\n'
         b'Subject: KYC pending\n\nUpdate your bank details today or your account is blocked.')


class Reply:
    def __init__(self, data):
        self.data = data

    def raise_for_status(self):
        pass

    def json(self):
        return self.data


def fake_get(url, params=None, **_):
    if url == gmail.API:
        return Reply({"messages": [{"id": "abc123"}]})
    if params["format"] == "raw":
        return Reply({"raw": base64.urlsafe_b64encode(EMAIL).decode().rstrip("=")})
    return Reply({"payload": {"headers": [{"name": "Subject", "value": "<b>KYC</b>"}]}})


@pytest.fixture
def google(monkeypatch):
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "test-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "test-secret")
    monkeypatch.setattr(gmail.requests, "get", fake_get)
    monkeypatch.setattr(gmail.requests, "post", lambda *a, **k: Reply({"access_token": "t", "expires_in": 3600}))
    gmail._tokens.clear()


def login(client):
    client.post("/login", data={"username": "admin", "password": "test-admin-pass"})


def test_quiz_is_public_and_has_both_kinds(client):  # noqa: F811
    html = client.get("/quiz").get_data(as_text=True)
    assert html.count('class="card question"') == len(QUESTIONS)
    assert {q["phishing"] for q in QUESTIONS} == {True, False}


def test_admin_charts(client):  # noqa: F811
    login(client)
    assert client.get("/admin").status_code == 200          # empty database
    client.post("/submit", data={"url": "http://paypa1-secure-login.xyz/verify"})
    html = client.get("/admin").get_data(as_text=True)
    assert "Scans per day" in html and "paypa1-secure-login.xyz" in html


def test_gmail_without_keys(client, monkeypatch):  # noqa: F811
    monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
    login(client)
    assert b"Not set up yet" in client.get("/gmail").data
    assert client.post("/gmail/connect").status_code == 404


def test_gmail_flow(client, google):  # noqa: F811
    login(client)
    url = urlparse(client.post("/gmail/connect").headers["Location"])
    query = parse_qs(url.query)
    assert url.netloc == "accounts.google.com"
    assert query["scope"] == [gmail.SCOPE] and query["code_challenge_method"] == ["S256"]

    client.get(f"/gmail/callback?code=x&state={query['state'][0]}")
    listing = client.get("/gmail").get_data(as_text=True)
    assert "&lt;b&gt;KYC" in listing and "<b>KYC" not in listing

    result = client.post("/gmail/scan/abc123").get_data(as_text=True)
    assert "support@sender-host.top" in result and "not saved" in result
    with web.app.app_context():
        assert web.Scan.query.count() == 0

    client.post("/gmail/disconnect")
    assert not gmail._tokens


def test_gmail_rejects_a_forged_callback(client, google):  # noqa: F811
    login(client)
    client.post("/gmail/connect")
    client.get("/gmail/callback?code=x&state=wrong")
    assert not gmail._tokens


def test_gmail_bad_message_id(client, google):  # noqa: F811
    with pytest.raises(gmail.GmailError):
        gmail.fetch_raw("t", "../../x")
