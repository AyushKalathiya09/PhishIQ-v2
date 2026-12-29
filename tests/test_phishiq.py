import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ["PHISHIQ_OFFLINE"] = "1"
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(tempfile.mkdtemp()) / "test.db").as_posix()
os.environ["SECRET_KEY"] = "test-only"
os.environ["ADMIN_PASSWORD"] = "test-admin-pass"
os.environ["DEMO_PASSWORD"] = ""
os.chdir(ROOT)

import joblib
import pytest
from werkzeug.security import check_password_hash, generate_password_hash

import app as web
import ml_model
from features import SHORTENERS, parse_url, spoofed_brand

model = joblib.load(ROOT / "model.pkl")


def risk(url):
    return ml_model.predict_url(url, model)[0]


@pytest.mark.parametrize("url", [
    "https://www.google.com",
    "https://github.com/login",
    "https://accounts.google.com/signin",
    "https://apple.stackexchange.com/questions",
    "https://stackoverflow.com/questions/11227809/why-is-processing-a-sorted-array-faster",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://www.microsoft.com",
])
def test_well_known_sites_are_low_risk(url):
    assert risk(url) == "Low Risk"


@pytest.mark.parametrize("url", [
    "https://www.rru.ac.in",
    "https://www.rru.ac.in/admissions",
    "https://www.flipkart.com",
    "https://www.nytimes.com",
    "https://docs.djangoproject.com/en/5.0/intro/",
])
def test_ordinary_sites_are_not_high_risk(url):
    assert risk(url) != "High Risk"


@pytest.mark.parametrize("url", [
    "http://paypa1-secure-login.xyz/verify",
    "https://secure-paypal-account-update.com/signin",
    "http://paypal.com.account-check.top/login",
    "http://192.168.10.5/bank/login.php",
])
def test_obvious_phishing_is_high_risk(url):
    assert risk(url) == "High Risk"


def test_free_hosting_is_flagged():
    assert risk("https://random-words-here.pages.dev/") == "Medium Risk"
    assert risk("https://www.facebook-2025.blogspot.com/") == "High Risk"
    assert risk("https://my-netflix-offer.vercel.app/") == "High Risk"


def test_brand_match_needs_a_whole_word():
    assert spoofed_brand("https://websbi.example.com") is None
    assert spoofed_brand("https://pineapple.com") is None
    assert spoofed_brand("https://apple-id.example.com") == "apple"


def test_shortener_match_is_exact():
    # "t.co" used to match inside "microsoft.com".
    assert parse_url("https://microsoft.com")[3] not in SHORTENERS
    assert risk("https://bit.ly/3abcde") == "Medium Risk"


def test_user_content_on_trusted_domain_is_still_checked():
    reasons = ml_model.predict_url("https://sites.google.com/view/paypal-login-verify", model)[1]
    assert "Contains phishing keywords" in reasons


@pytest.fixture
def client():
    web.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    web.limiter.reset()
    with web.app.app_context():
        web.db.drop_all()
        web.initialize_database()
    return web.app.test_client()


def test_old_default_passwords_are_replaced(client):
    with web.app.app_context():
        admin = web.User.query.filter_by(username="admin").one()
        admin.password = generate_password_hash("admin123")
        web.db.session.add(web.User(username="demo", email="demo@phishiq.com",
                                    password=generate_password_hash("demo123")))
        web.db.session.commit()
        web.create_default_users()
        for user in web.User.query.all():
            assert not check_password_hash(user.password, f"{user.username}123")


def test_password_can_be_set_after_it_was_disabled(client):
    with web.app.app_context():
        web._ensure_user("admin", "admin", "a-new-password")
        web.db.session.commit()
        admin = web.User.query.filter_by(username="admin").one()
        assert check_password_hash(admin.password, "a-new-password")


def test_no_demo_account_unless_configured(client):
    with web.app.app_context():
        assert web.User.query.filter_by(username="demo").first() is None


def test_login_scan_and_bad_input(client):
    client.post("/login", data={"username": "admin", "password": "test-admin-pass"})
    ok = client.post("/submit", data={"url": "https://github.com/login"})
    assert ok.status_code == 200 and b"Low Risk" in ok.data
    for bad in ["javascript:alert(1)", "http://[bad", "http://a.com:99999", "http://" + "a" * 600]:
        assert client.post("/submit", data={"url": bad}).status_code == 302


def test_login_is_rate_limited(client):
    codes = [client.post("/login", data={"username": "x", "password": "y"}).status_code
             for _ in range(12)]
    assert codes[-1] == 429
