"""Check an email (pasted text or .eml file) for signs of fraud.

Rule based: every point added to the score comes with a reason the user can read.
The email is only parsed. Nothing is opened, rendered or executed.
"""
import os
import re
from concurrent.futures import ThreadPoolExecutor
from email import message_from_bytes, message_from_string, policy
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path

import joblib

from features import BRANDS, parse_url
from ml_model import predict_url

MAX_LINKS = 10

_MODEL_PATH = Path(__file__).with_name('email_model.pkl')
_wording_model = joblib.load(_MODEL_PATH) if os.path.exists(_MODEL_PATH) else None
# Deliberately high: ordinary business mail often scores 0.8 on this model.
WORDING_THRESHOLD = 0.9

URL_RE = re.compile(r'''(?:https?://|www\.)[^\s<>"')\]]+''', re.I)

FREE_MAIL = {'gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'live.com',
             'proton.me', 'protonmail.com', 'aol.com', 'yandex.com', 'mail.com',
             'rediffmail.com', 'icloud.com'}

# (points, message, pattern). Each counts once.
LANGUAGE_RULES = [
    (15, "Creates urgency or a deadline",
     r"\b(urgent(ly)?|immediate(ly)?|within \d+ ?(hours?|days?)|act now|expires? (today|soon)|last (chance|warning)|final notice)\b"),
    (20, "Threatens to block, suspend or penalise you",
     r"\b(account|card|service|number|kyc)\b[^.\n]{0,60}\b(suspended|blocked|locked|disabled|terminated|deactivated|closed)\b|\blegal action\b|\barrest\b"),
    (25, "Asks for a password, OTP, PIN or card details",
     r"\b(verify|confirm|update|enter|share|send|submit)\b[^.\n]{0,50}\b(password|otp|pin|cvv|card (number|details)|login details|credentials|bank details|aadhaar|pan)\b"),
    (20, "Promises a prize, lottery, refund or easy money",
     r"\b(you(')?ve won|you have won|winner|lottery|prize|jackpot|cash ?back of|tax refund|inheritance|work from home and earn)\b"),
    (20, "Asks for payment, gift cards or cryptocurrency",
     r"\b(gift ?cards?|bitcoin|crypto(currency)?|western union|processing fee|registration fee|wire transfer)\b"),
    (10, "Pushes you to click a link or open a file",
     r"\b(click (here|below|the link|this link)|open the attach(ed|ment)|download the attach(ed|ment)|log ?in here)\b"),
    (5, "Uses a generic greeting instead of your name",
     r"\bdear (customer|user|sir|madam|account holder|valued \w+|member)\b"),
]

DANGEROUS_EXT = {'exe', 'scr', 'bat', 'cmd', 'js', 'vbs', 'jar', 'msi', 'apk',
                 'ps1', 'hta', 'lnk', 'iso', 'img'}
RISKY_EXT = {'zip', 'rar', '7z', 'html', 'htm', 'svg', 'docm', 'xlsm', 'pptm'}


class _LinkParser(HTMLParser):
    """Collect visible text and (href, link text) pairs from an HTML body."""

    def __init__(self):
        super().__init__()
        self.links, self.text = [], []
        self._href, self._label, self._skip = None, [], False

    def handle_starttag(self, tag, attrs):
        if tag in ('script', 'style'):
            self._skip = True
        elif tag == 'a':
            self._href, self._label = dict(attrs).get('href'), []

    def handle_endtag(self, tag):
        if tag in ('script', 'style'):
            self._skip = False
        elif tag == 'a' and self._href:
            self.links.append((self._href.strip(), ''.join(self._label).strip()))
            self._href = None

    def handle_data(self, data):
        if not self._skip:
            self.text.append(data)
            if self._href:
                self._label.append(data)


def _domain(address):
    host = address.rpartition('@')[2].strip().strip('>').lower()
    return parse_url(host)[3] if host else ''


def _parse(raw):
    """Return (message or None, plain body)."""
    text = raw.decode('utf-8', 'replace') if isinstance(raw, bytes) else raw
    looks_like_email = re.match(
        r'\s*(from|to|subject|date|received|return-path|delivered-to|mime-version|'
        r'authentication-results|x-[\w-]+|dkim-signature|message-id):', text, re.I)
    if not looks_like_email:
        return None, text
    if isinstance(raw, bytes):
        return message_from_bytes(raw.lstrip(), policy=policy.default), ''
    return message_from_string(text.lstrip(), policy=policy.default), ''


def _bodies_and_attachments(message):
    plain, html, attachments = [], [], []
    for part in message.walk():
        if part.is_multipart():
            continue
        name = part.get_filename()
        if name:
            attachments.append(name)
            continue
        kind = part.get_content_type()
        if kind not in ('text/plain', 'text/html'):
            continue
        try:
            content = part.get_content()
        except (LookupError, ValueError):   # unknown or broken encoding
            content = (part.get_payload(decode=True) or b'').decode('utf-8', 'replace')
        (html if kind == 'text/html' else plain).append(content)
    return '\n'.join(plain), '\n'.join(html), attachments


def _check_sender(message, add):
    name, address = parseaddr(str(message.get('From', '')))
    domain = _domain(address)
    claimed = f"{name} {message.get('Subject', '')}".lower()

    for brand, official in BRANDS.items():
        if re.search(rf'\b{brand}\b', name.lower()) and domain and domain not in official:
            add(35, f"Sender calls itself '{name}' but writes from {domain}")
            break
    if domain in FREE_MAIL and re.search(
            r'\b(bank|support|security|customer care|helpdesk|admin|official|team)\b', claimed):
        add(20, f"Claims to be an organisation but uses a free {domain} address")

    reply = _domain(parseaddr(str(message.get('Reply-To', '')))[1])
    if reply and domain and reply != domain:
        add(20, f"Replies go to a different domain ({reply}) than the sender ({domain})")

    results = ' '.join(str(v) for v in message.get_all('Authentication-Results', [])).lower()
    for check, points in (('spf', 20), ('dkim', 20), ('dmarc', 30)):
        if re.search(rf'\b{check}=(fail|softfail|permerror)', results):
            add(points, f"{check.upper()} check failed: the sender may be forged")
    return name, address


def _check_attachments(names, add):
    for name in names:
        parts = name.lower().split('.')
        ext = parts[-1] if len(parts) > 1 else ''
        if ext in DANGEROUS_EXT:
            double = " disguised with a double extension" if len(parts) > 2 else ""
            add(60, f"Attachment '{name}' is a program{double} - do not open it")
        elif ext in RISKY_EXT:
            add(20, f"Attachment '{name}' is a type often used to hide malware or fake logins")


def analyze_email(raw, model, extra_links=()):
    findings, total = [], 0

    def add(points, message):
        nonlocal total
        total += points
        findings.append({'points': points, 'text': message})

    message, body = _parse(raw)
    html, attachments, sender, subject = '', [], '', ''
    if message is not None:
        body, html, attachments = _bodies_and_attachments(message)
        subject = str(message.get('Subject', ''))
        name, address = _check_sender(message, add)
        sender = f"{name} <{address}>" if name else address
    elif re.search(r'</?(a|p|div|html|body|br)\b', body, re.I):
        body, html = '', body

    parser = _LinkParser()
    if html:
        parser.feed(html)
    text = f"{subject}\n{body}\n{' '.join(parser.text)}"

    for points, label, pattern in LANGUAGE_RULES:
        if re.search(pattern, text, re.I):
            add(points, label)

    if _wording_model is not None and len(text.split()) >= 5:
        if _wording_model.predict_proba([text[:20_000]])[0][1] >= WORDING_THRESHOLD:
            add(30, "Our language model finds the wording very similar to known phishing or spam")

    urls = []
    for href, label in parser.links:
        if not href.lower().startswith(('http://', 'https://')):
            continue
        urls.append(href)
        label = label[:300]
        shown = URL_RE.search(label) or re.search(r'\b[\w-]+(\.[\w-]+)*\.[a-z]{2,}\b', label, re.I)
        if shown:
            try:
                if parse_url(shown.group())[3] != parse_url(href)[3]:
                    add(35, f"A link shows '{shown.group()[:60]}' but really goes to "
                            f"{parse_url(href)[1][:60]}")
            except ValueError:
                pass
    urls += [u for u in extra_links if u.lower().startswith(('http://', 'https://'))]
    urls += [u.rstrip('.,;:!?') for u in URL_RE.findall(f"{body}\n{' '.join(parser.text)}")]

    unique = dict.fromkeys(u if '://' in u else 'http://' + u for u in urls if len(u) <= 2000)

    def check(url):
        try:
            risk, reasons, score = predict_url(url, model)
        except ValueError:
            risk, reasons, score = "Medium Risk", ["The link is badly formed"], 50
        return {'url': url, 'risk': risk, 'reasons': reasons, 'score': score}

    with ThreadPoolExecutor(max_workers=5) as pool:   # lookups can be slow
        links = list(pool.map(check, list(unique)[:MAX_LINKS]))

    _check_attachments(attachments, add)

    worst = max((link['score'] for link in links), default=0)
    if worst >= 75:
        add(40, "Contains a high risk link")
    elif worst >= 40:
        add(15, "Contains a suspicious link")

    score = min(total, 100)
    risk = "High Risk" if score >= 60 else "Medium Risk" if score >= 30 else "Low Risk"
    return {'risk': risk, 'score': score, 'sender': sender, 'subject': subject,
            'findings': sorted(findings, key=lambda f: -f['points']),
            'links': links, 'attachments': attachments,
            'had_headers': message is not None}
