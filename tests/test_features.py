"""Report approval, safe list, accounts, QR codes, PDF and the extension API."""
import io
import re

import cv2
from werkzeug.security import generate_password_hash

from test_phishiq import client, web  # noqa: F401  (client is a fixture)

HOSTED = "https://my-college-project.onrender.com/"


def login(client, username="admin", password="test-admin-pass"):
    client.get("/logout")
    return client.post("/login", data={"username": username, "password": password})


def add_user(username, password="secret-pass"):
    with web.app.app_context():
        user = web.User(username=username, email=f"{username}@example.com",
                        password=generate_password_hash(password))
        web.db.session.add(user)
        web.db.session.commit()
        return user.id


def scan(client, url):
    return client.post("/submit", data={"url": url}).get_data(as_text=True)


def test_report_counts_only_after_approval(client):  # noqa: F811
    login(client)
    url = "https://en.wikipedia.org/wiki/Reported"
    client.post("/report", data={"url": url})
    assert "Low Risk" in scan(client, url)
    with web.app.app_context():
        report = web.Report.query.one()
        assert report.status == "pending"
        report_id = report.id
    client.post(f"/admin/reports/{report_id}/approve")
    assert "confirmed by an admin" in scan(client, url)
    client.post(f"/admin/reports/{report_id}/reject")
    assert "Low Risk" in scan(client, url)


def test_safe_list(client):  # noqa: F811
    login(client)
    assert "Medium Risk" in scan(client, HOSTED)
    client.post("/admin/safe-sites", data={"host": HOSTED})
    assert "safe list" in scan(client, HOSTED)
    assert client.post("/admin/safe-sites", data={"host": "not a host"}).status_code == 302
    with web.app.app_context():
        assert web.SafeSite.query.count() == 1


def test_admin_actions_are_hidden_from_users(client):  # noqa: F811
    add_user("sam")
    login(client, "sam", "secret-pass")
    assert client.get("/admin/users").status_code == 404
    assert client.get("/admin/safe-sites").status_code == 404
    assert client.post("/admin/reports/1/approve").status_code == 404
    assert client.post("/admin/users/1/reset-link").status_code == 404


def test_users_delete_only_their_own_history(client):  # noqa: F811
    login(client)
    scan(client, "https://github.com/a")
    add_user("sam")
    login(client, "sam", "secret-pass")
    scan(client, "https://github.com/b")
    with web.app.app_context():
        admin_scan = web.Scan.query.filter_by(url="https://github.com/a").one().id
    client.post(f"/delete_scan/{admin_scan}")
    client.post("/history/clear")
    with web.app.app_context():
        assert [s.url for s in web.Scan.query] == ["https://github.com/a"]


def test_reset_link_works_once(client):  # noqa: F811
    user_id = add_user("sam")
    login(client)
    html = client.post(f"/admin/users/{user_id}/reset-link").get_data(as_text=True)
    link = re.search(r"/reset-password/[\w.\-]+", html).group()
    client.get("/logout")
    client.post(link, data={"password": "brand-new-pass", "confirm_password": "brand-new-pass"})
    assert login(client, "sam", "brand-new-pass").headers["Location"].endswith("/dashboard")
    client.get("/logout")
    assert client.get(link).status_code == 302


def test_change_password_needs_the_old_one(client):  # noqa: F811
    add_user("sam")
    login(client, "sam", "secret-pass")
    new = {"password": "another-pass", "confirm_password": "another-pass"}
    client.post("/account", data={**new, "current_password": "wrong"})
    assert login(client, "sam", "secret-pass").status_code == 302
    client.post("/account", data={**new, "current_password": "secret-pass"})
    assert login(client, "sam", "another-pass").headers["Location"].endswith("/dashboard")


def test_extension_api(client):  # noqa: F811
    login(client)
    html = client.get("/account").get_data(as_text=True)
    token = re.search(r'id="token" type="password" value="([^"]+)"', html).group(1)
    client.get("/logout")
    auth = {"Authorization": f"Bearer {token}"}
    ok = client.post("/api/check", json={"url": "https://github.com/login"}, headers=auth)
    assert ok.status_code == 200 and ok.json["risk"] == "Low Risk"
    assert client.post("/api/check", json={"url": "https://github.com"}).status_code == 401
    for bad in [{"url": "javascript:1"}, {"url": 5}, [1], None]:
        assert client.post("/api/check", json=bad, headers=auth).status_code == 400


def qr_png(text):
    code = cv2.QRCodeEncoder.create().encode(text)
    code = cv2.resize(code, None, fx=8, fy=8, interpolation=cv2.INTER_NEAREST)
    return io.BytesIO(cv2.imencode(".png", code)[1].tobytes())


def upload_qr(client, data):
    return client.post("/qr-scanner", data={"image": (data, "code.png")},
                       content_type="multipart/form-data").get_data(as_text=True)


def test_qr_codes(client):  # noqa: F811
    login(client)
    assert "High Risk" in upload_qr(client, qr_png("http://paypa1-secure-login.xyz/verify"))
    upi = upload_qr(client, qr_png("upi://pay?pa=someone@bank&pn=Prize%20Office&am=500"))
    assert "UPI payment code" in upi and "someone@bank" in upi
    assert "not a readable picture" in upload_qr(client, io.BytesIO(b"not an image"))


def test_pdf_download_cannot_be_forged(client):  # noqa: F811
    login(client)
    html = scan(client, "http://paypa1-secure-login.xyz/verify")
    token = re.search(r'name="token" value="([^"]+)"', html).group(1)
    pdf = client.post("/report-pdf", data={"token": token})
    assert pdf.data.startswith(b"%PDF") and pdf.mimetype == "application/pdf"
    assert client.post("/report-pdf", data={"token": token + "x"}).status_code == 400


def test_old_reports_move_to_review_queue(client):  # noqa: F811
    with web.app.app_context():
        admin = web.User.query.filter_by(username="admin").one()
        web.db.session.add(web.Scan(user_id=admin.id, url="http://old.example", is_reported=True))
        web.db.session.commit()
        web.move_old_reports()
        web.move_old_reports()
        assert web.Report.query.one().status == "pending"
