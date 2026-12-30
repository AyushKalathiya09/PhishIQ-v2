"""Check an email (pasted text or .eml file) for signs of fraud.

Rule based: every point added to the score comes with a reason the user can read.
The email is only parsed. Nothing is opened, rendered or executed.
"""
import os
import re
from concurrent.futures import ThreadPoolExecutor
from email import message_from_bytes, message_from_string, policy
from email.message import EmailMessage
from email.policy import EmailPolicy
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import Path

import joblib

from features import BRANDS, parse_url
from ml_model import OFFLINE, _get_domain_age, predict_url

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

# The same signs in Hindi, Gujarati and Hinglish (Hindi typed in English letters).
INDIAN_PHRASES = {
    "Creates urgency or a deadline":
        r"तुरंत|आज ही|24 घंटे|તાત્કાલિક|તરત જ|આજે જ|24 કલાક|\b(turant|aaj hi|24 ghante)\b",
    "Threatens to block, suspend or penalise you":
        r"(खाता|अकाउंट|कार्ड|केवाईसी|सिम)[^.।\n]{0,60}(बंद|ब्लॉक)|(ખાતું|એકાઉન્ટ|કાર્ડ|કેવાયસી|સિમ)[^.\n]{0,60}(બંધ|બ્લોક)"
        r"|\b(khata|account|card|kyc|sim)\b[^.\n]{0,60}\b(band|block) ho",
    "Asks for a password, OTP, PIN or card details":
        r"(ओटीपी|OTP|पासवर्ड|पिन)[^.।\n]{0,30}(भेजें|भेजो|बताएं|बताओ|शेयर करें|दर्ज करें)"
        r"|(ઓટીપી|OTP|પાસવર્ડ|પિન)[^.\n]{0,30}(મોકલો|જણાવો|શેર કરો|દાખલ કરો)"
        r"|\b(otp|password|pin)\b[^.\n]{0,30}\b(bhejo|bhejiye|bhejein|batao|bataye|batayein|share karo|share karein)\b",
    "Promises a prize, lottery, refund or easy money":
        r"लॉटरी|इनाम जीत|आपने जीता|લોટરી|ઇનામ જીત|તમે જીત્યા|\b(inaam|jeeta hai)\b",
    "Asks for payment, gift cards or cryptocurrency":
        r"(फीस|शुल्क)[^.।\n]{0,20}(भरें|जमा करें)|(ફી|ચાર્જ)[^.\n]{0,20}(ભરો|જમા કરો)",
}
LANGUAGE_RULES = [(points, label, f"{pattern}|{INDIAN_PHRASES[label]}" if label in INDIAN_PHRASES else pattern)
                  for points, label, pattern in LANGUAGE_RULES]

# "Never share your OTP" is advice, not a request for it.
WARNING_BEFORE = re.compile(r"(?<!if you )\b(do not|don'?t|never)\s+(ever\s+)?$", re.I)


def _rule_matches(pattern, text):
    for match in re.finditer(pattern, text, re.I):
        advice = (match.group().lower().startswith(('share', 'send'))
                  and WARNING_BEFORE.search(text[max(0, match.start() - 30):match.start()]))
        if not advice:
            yield match


DANGEROUS_EXT = {'exe', 'scr', 'bat', 'cmd', 'js', 'vbs', 'jar', 'msi', 'apk',
                 'ps1', 'hta', 'lnk', 'iso', 'img'}
RISKY_EXT = {'zip', 'rar', '7z', 'html', 'htm', 'svg', 'docm', 'xlsm', 'pptm'}


class _Lenient(EmailPolicy):
    """Python's header parser crashes on some broken headers; keep those as plain text."""

    def header_fetch_parse(self, name, value):
        try:
            return super().header_fetch_parse(name, value)
        except Exception:
            return ' '.join(str(value).split()).encode('utf-8', 'replace').decode()


LENIENT = _Lenient()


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
    try:
        return parse_url(host)[3] if host else ''
    except ValueError:
        return ''


def _parse(raw):
    """Return (message or None, plain body)."""
    text = raw.decode('utf-8', 'replace') if isinstance(raw, bytes) else raw
    looks_like_email = re.match(
        r'\s*(from|to|subject|date|received|return-path|delivered-to|mime-version|'
        r'authentication-results|x-[\w-]+|dkim-signature|message-id):', text, re.I)
    text = text.lstrip('\ufeff')
    if not looks_like_email:
        looks_like_email = (re.match(r'\s*[A-Za-z][\w-]*:', text)
                            and re.search(r'^From:.*@', text, re.M | re.I))
    if not looks_like_email:
        return None, text
    if isinstance(raw, bytes):
        return message_from_bytes(raw.removeprefix(b'\xef\xbb\xbf').lstrip(), policy=LENIENT), ''
    return message_from_string(text.lstrip(), policy=LENIENT), ''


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


def _fake_headers(name, address, subject):
    headers = EmailMessage(policy=policy.default)
    try:
        headers['From'] = f'"{name.replace(chr(34), "")}" <{address}>'
        headers['Subject'] = subject
    except (ValueError, IndexError):
        pass
    return headers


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


def _header(message, name):
    """A header as text; broken headers must not stop the scan."""
    try:
        return ' '.join(str(message.get(name, '')).split())[:300]
    except Exception:
        return ''


def _auth_result(results, check):
    found = re.search(rf'\b{check}=(\w+)', results, re.I)
    return found.group(1).lower() if found else 'not found'


def _origin_server(message):
    """The oldest "Received" line: where the message first entered the mail system.
    Lines written before the receiving provider can be forged."""
    received = message.get_all('Received', [])
    if not received:
        return ''
    oldest = ' '.join(str(received[-1]).split())
    host = re.search(r'\bfrom\s+([^\s;()]+)', oldest, re.I)
    ip = re.search(r'\[(\d{1,3}(?:\.\d{1,3}){3})\]', oldest)
    return ' / '.join(m.group(1)[:100] for m in (host, ip) if m)


def _addresses(message, name):
    try:
        pairs = getaddresses([str(v) for v in message.get_all(name, [])])
    except Exception:
        return ''
    return ', '.join(address for _, address in pairs if address)[:300]


def _email_details(message):
    """Everything the headers say about who sent what to whom."""
    name, address = parseaddr(_header(message, 'From'))
    results = _header(message, 'Authentication-Results')   # first one: added by your provider
    rows = [
        ('Sender name', name),
        ('Sender email', address),
        ('Sender domain', _domain(address)),
        ('Sent to', _addresses(message, 'To')),
        ('Copy to (Cc)', _addresses(message, 'Cc')),
        ('Replies go to', _addresses(message, 'Reply-To')),
        ('Return path', _addresses(message, 'Return-Path')),
        ('Subject', _header(message, 'Subject')),
        ('Date', _header(message, 'Date')),
        ('Sending server', _origin_server(message)),
        ('Message ID', _header(message, 'Message-ID')),
        ('SPF', _auth_result(results, 'spf')),
        ('DKIM', _auth_result(results, 'dkim')),
        ('DMARC', _auth_result(results, 'dmarc')),
    ]
    return [(label, value or 'not present') for label, value in rows]


ADDRESS_LINE = re.compile(r'^(?:From:\s*)?"?([^<\n]{0,80}?)"?\s*<([^<>\s]+@[^<>\s]+)>')


def _pdf_details(text):
    """Best effort: find sender, recipient and subject in a printed email."""
    lines = [line.strip() for line in text.splitlines() if line.strip()][:40]
    name = address = subject = to = ''
    start = 0
    for i, line in enumerate(lines):
        if re.fullmatch(r'\d+ messages?', line) and i:     # Gmail print layout
            subject, start = lines[i - 1], i + 1
            break
    for line in lines[start:]:
        found = ADDRESS_LINE.match(line)
        if found and not address:
            name, address = found.group(1).strip(), found.group(2)
        elif line.lower().startswith('to:') and not to:
            to = line[3:].strip()
        elif line.lower().startswith('subject:') and not subject:
            subject = line[8:].strip()
    return name, address, to[:300], subject[:300]


def _highlight(text, risky_links):
    """Split the message into (text, warning or None) pieces for marking."""
    text = re.sub(r'\n\s*\n\s*', '\n\n', text).strip()[:6000]
    spans = []
    for _, label, pattern in LANGUAGE_RULES:
        spans += [(m.start(), m.end(), label) for m in _rule_matches(pattern, text)]
    for found in URL_RE.finditer(text):
        link = found.group().rstrip('.,;:!?')
        if (link if '://' in link else 'http://' + link) in risky_links:
            spans.append((found.start(), found.start() + len(link), "Risky link"))
    pieces, end = [], 0
    for start, stop, label in sorted(spans):
        if start >= end:
            pieces += [(text[end:start], None), (text[start:stop], label)]
            end = stop
    pieces.append((text[end:], None))
    return [piece for piece in pieces if piece[0]]


def _check_attachments(names, add):
    for name in names:
        parts = name.lower().split('.')
        ext = parts[-1] if len(parts) > 1 else ''
        if ext in DANGEROUS_EXT:
            double = " disguised with a double extension" if len(parts) > 2 else ""
            add(60, f"Attachment '{name}' is a program{double} - do not open it")
        elif ext in RISKY_EXT:
            add(20, f"Attachment '{name}' is a type often used to hide malware or fake logins")


def analyze_email(raw, model, extra_links=(), from_pdf=False):
    findings, total = [], 0

    def add(points, message):
        nonlocal total
        total += points
        findings.append({'points': points, 'text': message})

    message, body = _parse(raw)
    html, attachments, sender, subject = '', [], '', ''
    details = []
    if message is None and from_pdf:
        name, address, to, subject = _pdf_details(body)
        if address:
            details = [('Sender name', name), ('Sender email', address),
                       ('Sender domain', _domain(address)), ('Sent to', to), ('Subject', subject)]
            details = [(label, value or 'not found') for label, value in details]
            _check_sender(_fake_headers(name, address, subject), add)
            sender = f"{name} <{address}>" if name else address
    if message is not None:
        body, html, attachments = _bodies_and_attachments(message)
        subject = str(message.get('Subject', ''))
        details = _email_details(message)
        name, address = _check_sender(message, add)
        sender = f"{name} <{address}>" if name else address
    elif not from_pdf and re.search(r'</?(a|p|div|html|body|br)\b[^@>]*>', body, re.I):
        body, html = '', body

    parser = _LinkParser()
    if html:
        parser.feed(html)
    text = f"{subject}\n{body}\n{' '.join(parser.text)}"

    for points, label, pattern in LANGUAGE_RULES:
        if next(_rule_matches(pattern, text), None):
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

    # A sender domain registered days ago is a strong warning.
    sender_domain = _domain(parseaddr(sender)[1])
    if sender_domain and not OFFLINE:
        age = _get_domain_age(sender_domain)
        if age is not None:
            details.append(('Sender domain age', f"{age} days"))
            if age < 30:
                add(30, f"The sender's domain {sender_domain} is less than 30 days old")

    worst = max((link['score'] for link in links), default=0)
    if worst >= 75:
        add(40, "Contains a high risk link")
    elif worst >= 50:
        add(15, "Contains a suspicious link")

    score = min(total, 100)
    risk = "High Risk" if score >= 60 else "Medium Risk" if score >= 30 else "Low Risk"
    verdict = {"High Risk": "Likely phishing - do not trust this email",
               "Medium Risk": "Suspicious - check before you act",
               "Low Risk": "No phishing signs found"}[risk]
    shown_body = body.strip() or ' '.join(' '.join(parser.text).split())
    marked = _highlight(f"{subject}\n\n{shown_body}" if subject else shown_body,
                        {link['url'] for link in links if link['risk'] != "Low Risk"})

    return {'marked': marked, 'verdict': verdict, 'details': details, 'risk': risk, 'score': score, 'sender': sender, 'subject': subject,
            'findings': sorted(findings, key=lambda f: -f['points']),
            'links': links, 'attachments': attachments,
            'had_headers': message is not None}
