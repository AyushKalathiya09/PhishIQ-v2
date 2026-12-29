"""Every page renders, has one H1 and a unique title, and has no dead links."""
import io
import re

from test_phishiq import client, web  # noqa: F401  (client is a fixture)

PUBLIC = ["/", "/login", "/register", "/contact"]
PRIVATE = ["/dashboard", "/email-scanner", "/database", "/report",
           "/admin", "/admin/messages", "/admin/reported"]


def test_pages_titles_headings_and_links(client):  # noqa: F811
    pages = {p: client.get(p) for p in PUBLIC}
    client.post("/login", data={"username": "admin", "password": "test-admin-pass"})
    client.post("/submit", data={"url": "https://github.com/login"})
    client.post("/report", data={"url": "http://bad.example.top/login"})
    pages.update({p: client.get(p) for p in PRIVATE})

    titles, links = [], set()
    for path, response in pages.items():
        html = response.get_data(as_text=True)
        assert response.status_code == 200, path
        assert html.count("<h1") == 1, path
        assert re.search(r'<meta name="description" content="[^"]{10,}"', html), path
        titles.append(re.search(r"<title>(.*?)</title>", html, re.S).group(1))
        links.update(re.findall(r'(?:href|src)="(/[^"#]*)"', html))
    assert len(titles) == len(set(titles))

    links.discard("/logout")
    for link in links:
        assert client.get(link.replace("&amp;", "&")).status_code in (200, 302), link


def test_seo_files_and_404(client):  # noqa: F811
    for path in ["/robots.txt", "/sitemap.xml", "/llms.txt", "/static/social.png"]:
        assert client.get(path).status_code == 200, path
    missing = client.get("/no-such-page")
    assert missing.status_code == 404 and b"Page not found" in missing.data


def test_email_scanner_page(client):  # noqa: F811
    client.post("/login", data={"username": "admin", "password": "test-admin-pass"})
    pasted = client.post("/email-scanner", data={"email_text": "URGENT: verify your password now"})
    assert b"Warning signs" in pasted.data and b"not saved" in pasted.data
    upload = client.post("/email-scanner", data={"eml": (io.BytesIO(b"From: a@b.com\n\nhi"), "m.eml")},
                         content_type="multipart/form-data")
    assert b"Fraud score" in upload.data
    assert b"Paste the email text" in client.post("/email-scanner", data={}).data
    assert client.post("/email-scanner", data={"email_text": "a" * 1_100_000}).status_code == 413
    with web.app.app_context():
        assert web.Scan.query.count() == 0


def test_pdf_upload(client):  # noqa: F811
    from test_email import pdf_bytes
    client.post("/login", data={"username": "admin", "password": "test-admin-pass"})
    send = lambda data: client.post("/email-scanner", data={"eml": (io.BytesIO(data), "mail.pdf")},
                                    content_type="multipart/form-data").data
    assert b"Fraud score" in send(pdf_bytes("You have won a lottery, pay the processing fee."))
    assert b"could not be read" in send(b"junk")
