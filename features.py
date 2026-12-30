"""URL features and rules shared by training and live scanning.

Everything here is pure string analysis: no network, no API keys. train.py and
ml_model.py both call extract_features(), so the model sees the same numbers in
training and in production.
"""
import math
import re
from collections import Counter
from urllib.parse import urlparse

import tldextract

# Use the bundled public suffix list, so nothing is downloaded at run time.
_tld = tldextract.TLDExtract(suffix_list_urls=())

SHORTENERS = {'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'cutt.ly', 'rb.gy',
              'is.gd', 'ow.ly', 'buff.ly'}

# Brand name -> domains that really belong to it.
BRANDS = {
    'paypal':      {'paypal.com', 'paypal.me'},
    'amazon':      {'amazon.com', 'amazon.in', 'amazon.co.uk', 'amazonaws.com'},
    'google':      {'google.com', 'google.co.in', 'googleapis.com'},
    'facebook':    {'facebook.com'},
    'instagram':   {'instagram.com'},
    'apple':       {'apple.com'},
    'microsoft':   {'microsoft.com', 'microsoftonline.com'},
    'netflix':     {'netflix.com'},
    'twitter':     {'twitter.com'},
    'sbi':         {'sbi.co.in', 'onlinesbi.sbi', 'sbi.bank.in'},
    'icici':       {'icicibank.com', 'icicidirect.com', 'icici.bank.in'},
    'bankofindia': {'bankofindia.co.in', 'bankofindia.bank.in'},
    'whatsapp':    {'whatsapp.com', 'whatsapp.net'},
    'telegram':    {'telegram.org', 'telegram.me'},
    'roblox':      {'roblox.com'},
    'docusign':    {'docusign.com', 'docusign.net'},
    'metamask':    {'metamask.io'},
    'coinbase':    {'coinbase.com'},
}

# Platforms where anyone can publish a page for free.
FREE_HOSTS = {
    'pages.dev', 'workers.dev', 'r2.dev', 'trycloudflare.com', 'vercel.app',
    'netlify.app', 'github.io', 'gitbook.io', 'web.app', 'firebaseapp.com',
    'amplifyapp.com', 'amplify.app', 'ondigitalocean.app', 'herokuapp.com',
    'onrender.com', 'glitch.me', 'replit.app', 'repl.co', 'bolt.host',
    'weebly.com', 'wixsite.com', 'webflow.io', 'framer.app', 'wordpress.com',
    'blogspot.com', '000webhostapp.com', 'craftum.io', 'rehost.page',
}

# Well known sites where a brand name in the subdomain or path is normal.
TRUSTED_DOMAINS = set().union(*BRANDS.values()) | {
    'github.com', 'stackoverflow.com', 'stackexchange.com', 'wikipedia.org',
    'youtube.com', 'linkedin.com', 'reddit.com', 'mozilla.org', 'python.org',
}
TRUSTED_DOMAINS.discard('amazonaws.com')   # anyone can host files there

# Parts of trusted domains where strangers can publish their own pages.
USER_CONTENT_SUBDOMAINS = {'sites', 'docs', 'forms', 'drive', 'storage'}

SUSPICIOUS_TLDS = {'xyz', 'top', 'loan', 'club', 'tk', 'ml', 'ga', 'cf', 'gq'}
KEYWORDS = ['login', 'signin', 'verify', 'update', 'secure', 'account',
            'bank', 'password', 'confirm', 'webscr']

# "www" and the scheme are left out on purpose: in the training data they say
# more about how a row was collected than about whether the site is phishing.
FEATURE_NAMES = [
    'host_length', 'path_length', 'query_length', 'has_ip', 'has_at',
    'is_shortener', 'host_dots', 'host_hyphens', 'subdomain_count',
    'suspicious_tld', 'brand_spoof', 'keyword_count', 'host_digit_ratio',
    'host_entropy', 'path_depth', 'has_double_slash', 'has_port',
    'has_hex', 'has_punycode', 'query_params',
]


def entropy(text):
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def parse_url(url):
    """Split a URL, with or without scheme, into the parts the checks need."""
    url = url.strip()
    if '://' not in url:
        url = 'http://' + url
    parsed = urlparse(url)
    host = (parsed.hostname or '').rstrip('.')
    if host.startswith('www.'):
        host = host[4:]
    ext = _tld(host)
    registered = f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain
    return parsed, host, ext, registered


def url_parts(url):
    """The pieces of a link as (kind, label, text), to show which part is the real site."""
    try:
        parsed, _, _, registered = parse_url(url)
    except ValueError:
        return []
    host = (parsed.hostname or '').rstrip('.')
    if not host or not registered:
        return []
    before = host[:-len(registered)] if host.endswith(registered) else ''
    path = (parsed.path if parsed.path != '/' else '') + (f'?{parsed.query}' if parsed.query else '')
    scheme = url.split('://')[0].lower() + '://' if '://' in url else ''
    user = parsed.netloc.rpartition('@')[0]
    rows = [('start', 'Connection', scheme),
            ('trick', 'Text before @ (ignored by the browser)', user + '@' if user else ''),
            ('sub', 'Subdomain (anyone who owns the site can write this)', before),
            ('site', 'The real website', registered),
            ('path', 'Page on that website', path[:200])]
    return [row for row in rows if row[2]]


def is_ip(host):
    return bool(re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', host)) or ':' in host


def is_trusted(url):
    _, _, ext, registered = parse_url(url)
    if registered not in TRUSTED_DOMAINS:
        return False
    return not (set(ext.subdomain.split('.')) & USER_CONTENT_SUBDOMAINS)


def spoofed_brand(url):
    """Return the brand a URL seems to imitate, or None."""
    _, _, ext, registered = parse_url(url)
    if registered in TRUSTED_DOMAINS:
        return None
    # Whole words only, so "websbi" or "pineapple" do not count.
    words = re.split(r'[.\-_]', f"{ext.subdomain}.{ext.domain}".lower())
    for word in words:
        plain = word.translate(str.maketrans('013', 'ole'))
        for brand, official in BRANDS.items():
            if registered in official:
                return None
            if plain == brand or word.replace('1', 'l') == brand:
                return brand
    return None


def on_free_host(url):
    """True for a page someone published on a free hosting platform."""
    _, _, ext, registered = parse_url(url)
    if registered in FREE_HOSTS or ext.domain == 'blogspot':
        return bool(ext.subdomain)
    return (registered in TRUSTED_DOMAINS
            and bool(set(ext.subdomain.split('.')) & USER_CONTENT_SUBDOMAINS))


def brand_on_free_host(url):
    """A brand name anywhere in the address of a free-hosted page."""
    if not on_free_host(url):
        return None
    parsed, _, ext, _ = parse_url(url)
    text = f"{ext.subdomain}{parsed.path}".lower()
    # Short names such as "sbi" appear inside too many ordinary words.
    return next((b for b in BRANDS if len(b) >= 5 and b in text), None)


def extract_features(url):
    parsed, host, ext, registered = parse_url(url)
    path, query = parsed.path.rstrip('/'), parsed.query
    text = f"{host}{path}?{query}".lower()
    try:
        has_port = parsed.port not in (None, 80, 443)
    except ValueError:
        has_port = True

    values = {
        'host_length':      len(host),
        'path_length':      len(path),
        'query_length':     len(query),
        'has_ip':           is_ip(host),
        'has_at':           '@' in parsed.netloc,
        'is_shortener':     registered in SHORTENERS,
        'host_dots':        host.count('.'),
        'host_hyphens':     host.count('-'),
        'subdomain_count':  len(ext.subdomain.split('.')) if ext.subdomain else 0,
        'suspicious_tld':   ext.suffix in SUSPICIOUS_TLDS,
        'brand_spoof':      spoofed_brand(url) is not None,
        'keyword_count':    sum(word in text for word in KEYWORDS),
        'host_digit_ratio': sum(c.isdigit() for c in host) / max(len(host), 1),
        'host_entropy':     entropy(host),
        'path_depth':       path.count('/'),
        'has_double_slash': '//' in path,
        'has_port':         has_port,
        'has_hex':          '%' in text,
        'has_punycode':     'xn--' in host,
        'query_params':     len(query.split('&')) if query else 0,
    }
    return {name: float(values[name]) for name in FEATURE_NAMES}
