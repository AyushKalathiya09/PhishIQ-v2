"""Look inside a page for signs of a fake login form.

The server opens an address chosen by a user, so the fetch is restricted:
public IP addresses only (checked again on every redirect, and the connection
goes to the checked address), ports 80 and 443, no scripts, size and time limits.
"""
import ipaddress
import os
import re
import socket
import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import certifi
import urllib3

from features import BRANDS, parse_url

MAX_BYTES = 500_000
MAX_REDIRECTS = 3
SECONDS = 6
PORTS = {'http': 80, 'https': 443}
NAT64 = ipaddress.ip_network('64:ff9b::/96')     # can reach private IPv4 addresses
CARD_FIELD = re.compile(r'cc-number|card.?(number|no)\b|cardnumber|\bcvv\b', re.I)


def enabled():
    return os.environ.get('PHISHIQ_PAGE_CHECK') != '0'


def _public(address):
    ip = ipaddress.ip_address(address.split('%')[0])
    mapped = getattr(ip, 'ipv4_mapped', None)
    ip = mapped or ip
    return ip.is_global and not ip.is_multicast and not (ip.version == 6 and ip in NAT64)


def _safe_address(host, port):
    """One IP address for the host, only if every address it has is public."""
    addresses = [info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
    if not addresses or not all(_public(a) for a in addresses):
        raise ValueError("not a public address")
    return addresses[0]


def _get(url, deadline):
    """One request without following redirects. Returns (status, headers, body)."""
    parts = urlsplit(url)
    host = (parts.hostname or '').encode('idna').decode()
    port = PORTS.get(parts.scheme)
    if not host or not port or (parts.port or port) != port:
        raise ValueError("unsupported address")
    ip = _safe_address(host, port)
    options = {'timeout': urllib3.Timeout(connect=3, read=3), 'retries': False}
    if parts.scheme == 'https':
        pool = urllib3.HTTPSConnectionPool(ip, port, server_hostname=host, assert_hostname=host,
                                           ca_certs=certifi.where(), **options)
    else:
        pool = urllib3.HTTPConnectionPool(ip, port, **options)
    path = (parts.path or '/') + (f'?{parts.query}' if parts.query else '')
    with pool:
        response = pool.urlopen('GET', path, redirect=False, preload_content=False,
                                headers={'Host': host, 'User-Agent': 'PhishIQ-link-check',
                                         'Accept': 'text/html', 'Accept-Encoding': 'identity'})
        body = b''
        if response.status == 200 and 'html' in response.headers.get('Content-Type', ''):
            while len(body) < MAX_BYTES and time.monotonic() < deadline:
                chunk = response.read(16_384, decode_content=True)
                if not chunk:
                    break
                body += chunk
        response.close()
    return response.status, response.headers, body[:MAX_BYTES]


def fetch(url):
    """Return (final url, html) or None when the page cannot be read safely."""
    deadline = time.monotonic() + SECONDS
    try:
        for _ in range(MAX_REDIRECTS + 1):
            status, headers, body = _get(url, deadline)
            if status in (301, 302, 303, 307, 308) and headers.get('Location'):
                url = urljoin(url, headers['Location'])
                continue
            return (url, body.decode('utf-8', 'replace')) if body else None
    except Exception:    # unreachable, blocked or broken pages are not a verdict
        return None
    return None


class _Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.title, self.actions = '', []
        self.password = self.card = self._in_title = False
        self._action = ''

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'title':
            self._in_title = True
        elif tag == 'form':
            self._action = attrs.get('action') or ''
        elif tag == 'input':
            if (attrs.get('type') or '').lower() == 'password':
                self.password = True
                self.actions.append(self._action)
            names = ' '.join(attrs.get(k) or '' for k in ('name', 'id', 'autocomplete'))
            if CARD_FIELD.search(names):
                self.card = True
                self.actions.append(self._action)

    def handle_endtag(self, tag):
        if tag == 'title':
            self._in_title = False
        elif tag == 'form':
            self._action = ''

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def inspect(url, html):
    """Return [(minimum score, reason)] for what the page itself shows."""
    page = _Page()
    try:
        page.feed(html)
        parsed, _, _, registered = parse_url(url)
    except ValueError:
        return []
    if not (page.password or page.card):
        return []
    found = []
    asks = "card details" if page.card else "a password"

    for action in page.actions:
        try:
            target = parse_url(urljoin(url, action))[3]
        except ValueError:
            continue
        if target != registered:
            found.append((65, f"The page asks for {asks} and sends it to another site ({target[:60]})"))
            break
    for brand, official in BRANDS.items():
        if re.search(rf'\b{brand}\b', page.title, re.I) and registered not in official:
            found.append((65, f"The page asks for {asks} and calls itself '{brand}', "
                              "but is not its official website"))
            break
    if parsed.scheme == 'http':
        found.append((60, f"The page asks for {asks} without HTTPS"))
    if len(found) >= 2:     # two independent signs together are serious
        found = [(80, reason) for _, reason in found]
    return found


def check_page(url):
    """(findings, note). The note says whether the page could be read."""
    if not enabled():
        return [], None
    result = fetch(url if '://' in url else 'http://' + url)
    if result is None:
        return [], "The page itself could not be opened, so only the address was checked"
    findings = inspect(*result)
    return findings, None if findings else "The page was opened; no fake login signs were seen"
