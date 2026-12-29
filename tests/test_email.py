from pathlib import Path

import joblib

from test_phishiq import ROOT  # sets the offline test environment first
from email_scanner import analyze_email

model = joblib.load(Path(ROOT) / "model.pkl")

FRAUD = """From: PayPal Security <alerts@mail-check.top>
Reply-To: help@other-domain.xyz
Subject: Your account will be suspended
Authentication-Results: mx.example.com; spf=fail; dmarc=fail
Content-Type: text/html

<p>Dear customer, your account will be blocked within 24 hours.</p>
<p>Please verify your password now.</p>
<a href="http://paypa1-secure-login.xyz/verify">https://www.paypal.com/login</a>
"""

NORMAL = """From: Priya <priya@example.com>
Subject: Notes from today
Content-Type: text/plain

Hi, the notes from class are at https://en.wikipedia.org/wiki/Phishing
See you tomorrow.
"""


def texts(result):
    return " | ".join(f["text"] for f in result["findings"])


def test_fraud_email_is_high_risk():
    result = analyze_email(FRAUD, model)
    assert result["risk"] == "High Risk"
    for expected in ["writes from", "different domain", "SPF", "DMARC",
                     "really goes to", "password", "high risk link"]:
        assert expected in texts(result)


def test_normal_email_is_low_risk():
    assert analyze_email(NORMAL, model)["risk"] == "Low Risk"


def test_plain_pasted_message_works_without_headers():
    result = analyze_email("URGENT: you have won a lottery prize. Send the processing fee today.", model)
    assert not result["had_headers"]
    assert result["risk"] != "Low Risk"


def test_dangerous_attachment_from_eml_bytes():
    raw = (b"From: a@example.com\nSubject: invoice\nContent-Type: application/octet-stream\n"
           b"Content-Disposition: attachment; filename=invoice.pdf.exe\n\nMZ")
    result = analyze_email(raw, model)
    assert result["risk"] == "High Risk"
    assert "double extension" in texts(result)


def test_broken_input_does_not_crash():
    for raw in ["", "From:", b"\xff\xfe\x00", "http://[bad <a href='http://[x'>y</a>",
                "From: x\nContent-Type: text/plain; charset=nope\n\nhello"]:
        analyze_email(raw, model)


def test_wording_model_adds_a_reason_only_when_confident():
    scam = analyze_email("Dear customer, verify your password now or your account will be suspended", model)
    assert "language model" in texts(scam)
    notes = analyze_email("Hi, the notes from class are attached. See you tomorrow.", model)
    assert "language model" not in texts(notes)


def pdf_bytes(text, link=None):
    from fpdf import FPDF
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", size=11)
    if text:
        pdf.multi_cell(0, 6, text)
    if link:
        pdf.cell(60, 8, "Click here", link=link)
    return bytes(pdf.output())


def test_email_saved_as_pdf():
    from pdf_reader import read_pdf
    text, links = read_pdf(pdf_bytes("Dear customer, verify your password now.",
                                     "http://paypa1-secure-login.xyz/verify"))
    result = analyze_email(text, model, links)
    assert result["risk"] == "High Risk"
    assert [x["url"] for x in result["links"]] == ["http://paypa1-secure-login.xyz/verify"]


def test_unreadable_pdfs_give_a_message():
    import pytest
    from pdf_reader import read_pdf
    for data in [b"not a pdf", b"%PDF-1.4 broken", pdf_bytes("")]:
        with pytest.raises(ValueError):
            read_pdf(data)
