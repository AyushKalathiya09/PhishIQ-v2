"""Quiz, admin charts and Gmail scanning (Google is faked, nothing is sent)."""
import base64
from qr_scanner import upi_details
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


def test_page_check_refuses_private_addresses():
    import page_check
    for ip in ["127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "0.0.0.0",
               "::1", "fd00::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "224.0.0.1"]:
        assert not page_check._public(ip), ip
    assert page_check._public("8.8.8.8")
    for url in ["http://127.0.0.1/", "http://localhost/", "http://2130706433/",
                "file:///etc/passwd", "http://example.com:22/"]:
        assert page_check.fetch(url) is None, url


def test_page_check_follows_redirects_safely(monkeypatch):
    import page_check
    monkeypatch.setattr(page_check, "_safe_address", lambda host, port: (_ for _ in ()).throw(ValueError())
                        if host == "internal" else "8.8.8.8")
    real = page_check._get

    def hop(url, deadline):
        if "start" in url:
            return 302, {"Location": "http://internal/secret"}, b""
        return real(url, deadline)

    monkeypatch.setattr(page_check, "_get", hop)
    assert page_check.fetch("http://start.example/") is None


def test_page_check_finds_fake_logins():
    from page_check import inspect
    fake = ('<title>PayPal - Log in</title><form action="https://collector.xyz/x">'
            '<input type="password" name="p"></form>')
    found = inspect("https://some-site.top/login", fake)
    assert len(found) == 2 and {score for score, _ in found} == {80}
    normal = '<title>My blog</title><form action="/login"><input type="password"></form>'
    assert inspect("https://myblog.com/login", normal) == []
    assert inspect("https://news.com/a", "<title>PayPal raises fees</title><p>text</p>") == []


def test_result_pages_show_dial_and_marks(client):  # noqa: F811
    login(client)
    html = client.post("/submit", data={"url": "http://paypa1-secure-login.xyz/verify"}).get_data(as_text=True)
    assert 'class="dial high"' in html
    html = client.post("/email-scanner", data={"email_text":
        "Dear customer, verify your password now <script>x</script> at http://192.168.4.4/login"}).get_data(as_text=True)
    assert 'data-why="Asks for a password' in html and 'data-why="Risky link"' in html
    assert "<script>x" not in html


def test_try_it_works_without_login_and_saves_nothing(client):  # noqa: F811
    assert b'id="try-form"' in client.get("/").data
    data = client.post("/try", data={"url": "paypa1-secure-login.xyz/verify"}).get_json()
    assert data["risk"] == "High Risk"
    assert ["site", "The real website", "paypa1-secure-login.xyz"] in data["parts"]
    assert client.post("/try", data={"url": "hello"}).status_code == 400
    with web.app.app_context():
        assert web.Scan.query.count() == 0


def test_link_breakdown_shows_the_real_site():
    from features import url_parts
    parts = {kind: text for kind, _, text in url_parts("http://google.com@www.paypal.com.evil.top/a?b=1")}
    assert parts == {"start": "http://", "trick": "google.com@", "sub": "www.paypal.com.",
                     "site": "evil.top", "path": "/a?b=1"}
    assert url_parts("http://[bad") == []


def test_help_page(client):  # noqa: F811
    assert b"1930" in client.get("/help").data


SECRET = "Asks for a password, OTP, PIN or card details"


def found(text):
    from email_scanner import analyze_email
    from test_phishiq import web as site
    return [f["text"] for f in analyze_email(text, site.ml_model)["findings"]]


def test_safety_advice_is_not_a_request():
    assert SECRET not in found("Your OTP is 482913. Do not share your OTP or PIN with anyone.")
    assert SECRET not in found("We will never ask. Never send your password to anybody.")
    assert SECRET in found("Please share your OTP with our agent.")
    assert SECRET in found("If you do not share your OTP your card stops.")


def test_hindi_gujarati_and_hinglish_scams():
    for text in ["आपका बैंक खाता आज ही बंद हो जाएगा। तुरंत अपना OTP भेजें।",
                 "તમારું બેંક ખાતું બંધ થશે. તાત્કાલિક તમારો OTP મોકલો.",
                 "Aapka account block ho jayega, turant apna OTP batao"]:
        assert {SECRET, "Creates urgency or a deadline",
                "Threatens to block, suspend or penalise you"} <= set(found(text)), text
    assert SECRET not in found("कृपया अपना OTP किसी के साथ शेयर न करें।")


def test_sign_in_pages_keep_typed_name_but_never_the_password(client):  # noqa: F811
    page = client.post("/register", data={"username": "newperson", "email": "n@example.com",
                       "password": "secret-one", "confirm_password": "other"},
                       follow_redirects=True).get_data(as_text=True)
    assert 'value="newperson"' in page and 'value="n@example.com"' in page
    assert "secret-one" not in page and 'class="round"' in page
    page = client.post("/login", data={"username": "admin", "password": "wrong-pass"},
                       follow_redirects=True).get_data(as_text=True)
    assert 'value="admin"' in page and "wrong-pass" not in page
    assert 'value="admin"' not in client.get("/login").get_data(as_text=True)


@pytest.mark.parametrize("raw", ['From: "\n\nhi', "From: a@[\n\nhi", "Reply-To: a@[\nFrom: b@c.com\n\nhi",
                                 "From: ],:;<?b??=\n\nhi", "From: a@b.com\nContent-Type: =[%?b?\n ,;boundary*\n\nhi"])
def test_broken_email_headers_do_not_crash(client, raw):  # noqa: F811
    client.post("/login", data={"username": "admin", "password": "test-admin-pass"})
    assert client.post("/email-scanner", data={"email_text": raw}).status_code == 200


def test_bad_input_is_handled(client):  # noqa: F811
    for target in ("http://[", "/\\evil.example", "/\t/evil.example"):
        reply = client.post("/login", data={"username": "nobody", "password": "x", "next": target})
        assert reply.status_code == 302 and "evil" not in reply.headers["Location"]
    reply = client.post("/register", data={"username": "a" * 151, "email": "a@b.com",
                        "password": "secret-one", "confirm_password": "secret-one"}, follow_redirects=True)
    assert "at most 150" in reply.get_data(as_text=True)
    assert client.post("/contact", data={"name": "a\x00", "email": "a@b.com", "message": "m"}).status_code == 400
    client.post("/login", data={"username": "admin", "password": "test-admin-pass"})
    assert client.get("/database?page=99").status_code == 302
    assert client.get("/database?page=-1").status_code == 200
    assert upi_details("upi://[") is None
