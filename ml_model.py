import os, base64, time
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

import requests
from dotenv import load_dotenv

from page_check import check_page
from features import (SHORTENERS, brand_on_free_host, extract_features, is_ip,
                      is_trusted, on_free_host, parse_url, spoofed_brand)

load_dotenv()

# Set by the tests: no health checks, feeds or lookups over the network.
OFFLINE = os.environ.get("PHISHIQ_OFFLINE") == "1"

# ===================== API KEYS =====================

GOOGLE_API_KEY     = os.environ.get("GOOGLE_API_KEY", "")
URLSCAN_API_KEY    = os.environ.get("URLSCAN_API_KEY", "")
VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "")

# ── Safe Browsing startup sanity-check ───────────────────────────
_GSB_AVAILABLE: bool = False

def _check_gsb_availability():
    """Called once at import time to verify the Safe Browsing API key works."""
    global _GSB_AVAILABLE
    if not GOOGLE_API_KEY:
        print("[SafeBrowsing] WARNING: GOOGLE_API_KEY not set - Safe Browsing disabled.")
        return
    try:
        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_API_KEY}"
        payload = {
            "client": {"clientId": "phishiq-health", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": "https://example.com"}]
            }
        }
        r = requests.post(endpoint, json=payload, timeout=5)
        if r.status_code == 200:
            _GSB_AVAILABLE = True
            print("[SafeBrowsing] OK - API active and working.")
        elif r.status_code == 403:
            print("[SafeBrowsing] WARNING: 403 Forbidden - Safe Browsing API not enabled for this key.")
            print("  -> Enable it at: https://console.developers.google.com/apis/api/safebrowsing.googleapis.com")
        else:
            print(f"[SafeBrowsing] WARNING: Unexpected status {r.status_code} - disabling.")
    except Exception as e:
        print(f"[SafeBrowsing] WARNING: Health check failed: {e}")

if not OFFLINE:
    _check_gsb_availability()


# ===================== API CHECKS =====================

def check_google_safe_browsing(url):
    if not _GSB_AVAILABLE:
        return False
    try:
        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_API_KEY}"
        payload = {
            "client": {"clientId": "phishiq", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}]
            }
        }
        response = requests.post(endpoint, json=payload, timeout=5)
        return bool(response.json().get("matches"))
    except:
        return False


def check_urlscan(url):
    if not URLSCAN_API_KEY:
        return False
    try:
        headers = {"API-Key": URLSCAN_API_KEY}
        quoted  = url.replace("\\", "\\\\").replace('"', '\\"')
        params  = {"q": f'page.url:"{quoted}"', "size": 1}
        r = requests.get(
            "https://urlscan.io/api/v1/search/",
            headers=headers, params=params, timeout=5
        )
        results = r.json().get("results", [])
        if results:
            verdicts = results[0].get("verdicts", {})
            return verdicts.get("overall", {}).get("malicious", False)
        return False
    except:
        return False


def check_virustotal(url):
    if not VIRUSTOTAL_API_KEY:
        return False
    try:
        url_id  = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        headers = {"x-apikey": VIRUSTOTAL_API_KEY}
        r = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers, timeout=5
        )
        if r.status_code != 200:
            return False
        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        return stats.get("malicious", 0) >= 3
    except:
        return False


# ── OpenPhish feed — background daemon refresh ───────────────────
_openphish_feed: set        = set()
_openphish_last_fetch: float = 0.0
_OPENPHISH_TTL               = 6 * 3600          # 6 hours
_openphish_lock              = threading.Lock()


def _refresh_openphish_sync():
    """Fetch the OpenPhish feed and atomically update the cache.
    The HTTP request runs OUTSIDE the lock so concurrent scans are never blocked.
    The lock is only held for the quick in-memory set swap.
    """
    global _openphish_feed, _openphish_last_fetch
    now = time.time()

    # Fast path: check TTL without holding the lock (read is atomic in CPython)
    if now - _openphish_last_fetch < _OPENPHISH_TTL and _openphish_feed:
        return

    # Do the slow HTTP fetch entirely outside the lock
    try:
        r = requests.get("https://openphish.com/feed.txt", timeout=8)
        if r.status_code != 200:
            return
        new_feed = {line.strip() for line in r.text.splitlines() if line.strip()}
    except Exception as e:
        print(f"[OpenPhish] Feed refresh failed: {e}")
        return

    # Only lock for the fast in-memory swap — scans are never blocked here
    with _openphish_lock:
        # Double-check TTL inside lock to avoid double-fetch from two threads
        if now - _openphish_last_fetch < _OPENPHISH_TTL and _openphish_feed:
            return
        _openphish_feed       = new_feed
        _openphish_last_fetch = now
        print(f"[OpenPhish] Feed refreshed — {len(_openphish_feed)} entries")


def _start_openphish_background():
    """Daemon thread: pre-fetch at startup, then refresh every TTL seconds."""
    def _worker():
        _refresh_openphish_sync()
        while True:
            time.sleep(_OPENPHISH_TTL)
            _refresh_openphish_sync()
    t = threading.Thread(target=_worker, daemon=True, name="openphish-refresh")
    t.start()

# Fire-and-forget at import time — scans never block waiting for this
if not OFFLINE:
    _start_openphish_background()


def check_openphish(url: str) -> bool:
    url_stripped = url.strip().rstrip("/")
    with _openphish_lock:
        return url_stripped in _openphish_feed or (url_stripped + "/") in _openphish_feed


# ── Persistent thread pool for parallel external API calls ───────
# One pool shared across all requests — no per-request thread creation overhead
_API_EXECUTOR = ThreadPoolExecutor(max_workers=4, thread_name_prefix="phishiq-api")


# ===================== LOCAL BLACKLIST =====================
# Loaded ONCE at startup via load_local_blacklist().
# All subsequent lookups are pure O(1) set membership tests.

_local_blacklist: set = set()


def _normalize_url(url: str) -> str:
    """Lowercase + strip scheme + strip trailing slash for consistent matching."""
    url = url.strip().lower()
    for prefix in ["https://", "http://"]:
        if url.startswith(prefix):
            url = url[len(prefix):]
            break
    return url.rstrip("/")


def load_local_blacklist():
    """
    Public — call ONCE at app startup (inside initialize_database()).
    Reads malicious_phish.csv + verified_online.csv into a single in-memory set.
    """
    global _local_blacklist
    import pandas as pd

    try:
        df1 = pd.read_csv("malicious_phish.csv", usecols=["url", "type"])
        bad = df1[df1["type"].isin(["phishing", "malware"])]["url"]
        for url in bad:
            _local_blacklist.add(_normalize_url(str(url)))
        print(f"[Blacklist] malicious_phish.csv — {len(bad):,} phishing/malware URLs loaded")
    except FileNotFoundError:
        print("[Blacklist] malicious_phish.csv not found — skipping")
    except Exception as e:
        print(f"[Blacklist] malicious_phish.csv error: {e}")

    try:
        df2 = pd.read_csv("verified_online.csv", usecols=["url"])
        for url in df2["url"]:
            _local_blacklist.add(_normalize_url(str(url)))
        print(f"[Blacklist] verified_online.csv — {len(df2):,} PhishTank URLs loaded")
    except FileNotFoundError:
        print("[Blacklist] verified_online.csv not found — skipping")
    except Exception as e:
        print(f"[Blacklist] verified_online.csv error: {e}")

    print(f"[Blacklist] [OK] Total blacklisted URLs in memory: {len(_local_blacklist):,}")


def check_local_blacklist(url: str) -> bool:
    """O(1) set lookup — always instant regardless of blacklist size."""
    return _normalize_url(url) in _local_blacklist


# ===================== DOMAIN LOOKUPS =====================

def _get_domain_age(domain: str, timeout: float = 4.0):
    """Age in days from WHOIS, or None when it is unknown.
    A failed lookup must never look like a brand new domain."""
    result = [None]

    def _lookup():
        try:
            import whois
            from dateutil import parser as date_parser
            cd = whois.whois(domain).creation_date
            if isinstance(cd, list):
                cd = cd[0]
            if isinstance(cd, str):
                cd = date_parser.parse(cd)
            if cd:
                now = datetime.now(cd.tzinfo) if cd.tzinfo else datetime.now()
                result[0] = max((now - cd).days, 0)
        except Exception:
            pass

    t = threading.Thread(target=_lookup, daemon=True)
    t.start()
    t.join(timeout)
    return result[0]


# ===================== COMMUNITY LISTS =====================
# Filled by the app from its database before each scan.

_approved_reports: set = set()
_safe_hosts: set = set()


def set_community_lists(approved_urls, safe_hosts):
    global _approved_reports, _safe_hosts
    _approved_reports = {_normalize_url(u) for u in approved_urls}
    _safe_hosts = set(safe_hosts)


# ===================== PREDICT =====================

HIGH, MEDIUM = 75, 50


def _risk_label(score):
    if score >= HIGH:
        return "High Risk"
    return "Medium Risk" if score >= MEDIUM else "Low Risk"


def _known_bad(url):
    """Blacklists and threat intelligence APIs. Returns (score, reason) or None."""
    if _normalize_url(url) in _approved_reports:
        return 94, "Reported by users and confirmed by an admin"
    if check_local_blacklist(url):
        return 98, "Found in local blacklist (malicious_phish / PhishTank)"
    if check_openphish(url):
        return 96, "Found in OpenPhish community phishing database"
    if OFFLINE:
        return None

    checks = {
        _API_EXECUTOR.submit(check_google_safe_browsing, url):
            (100, "Flagged by Google Safe Browsing as malicious"),
        _API_EXECUTOR.submit(check_urlscan, url):
            (95, "Flagged by URLScan.io as malicious"),
        _API_EXECUTOR.submit(check_virustotal, url):
            (97, "Flagged by VirusTotal (3+ engines) as malicious"),
    }
    try:
        for future in as_completed(checks, timeout=8):
            if future.exception() is None and future.result():
                return checks[future]
    except Exception:
        pass   # timed out: fall through to the model
    return None


def predict_url(url: str, model, open_page: bool = False) -> tuple:
    """Return (risk, reasons, score). Known-bad lists first, then model + rules."""
    hit = _known_bad(url)
    if hit:
        return "High Risk", [hit[1]], hit[0]

    parsed, host, ext, registered = parse_url(url)
    if host in _safe_hosts and '@' not in parsed.netloc:
        return "Low Risk", [f"{host} is on the admin's safe list",
                            "Not found in any blacklist"], 5
    if is_trusted(url) and '@' not in parsed.netloc:
        return "Low Risk", [f"{registered} is a well known website",
                            "Not found in any blacklist"], 5

    features = extract_features(url)
    score = int(model.predict_proba([list(features.values())])[0][1] * 100)
    reasons = []

    if features['has_ip']:
        reasons.append("IP address used instead of domain")
        score = max(score, 60)
    if features['has_at']:
        reasons.append("Contains @ symbol")
        score = max(score, 60)
    if features['has_punycode']:
        reasons.append("Look-alike (punycode) characters in domain")
        score = max(score, 50)

    brand = spoofed_brand(url)
    if brand:
        reasons.append(f"Uses the name '{brand}' but is not its official website")
        other = features['keyword_count'] or features['suspicious_tld']
        score = max(score, 80 if other else 55)

    if on_free_host(url):
        reasons.append("Hosted on a free platform where anyone can publish a page")
        hosted_brand = brand_on_free_host(url)
        if hosted_brand and not brand:
            reasons.append(f"Uses the name '{hosted_brand}' but is not its official website")
        risky = hosted_brand or features['keyword_count']
        score = max(score, 80 if risky else 50)

    if features['suspicious_tld']:   reasons.append("Suspicious top-level domain")
    if features['keyword_count']:    reasons.append("Contains phishing keywords")
    if features['subdomain_count'] >= 3: reasons.append("Too many subdomains")
    if features['host_hyphens'] >= 2:    reasons.append("Many hyphens in domain")
    if parsed.scheme == 'http':      reasons.append("Not using HTTPS")

    age = None
    if not OFFLINE and not is_ip(host):
        age = _get_domain_age(registered)
    if age is not None and age < 30:
        reasons.append("Very new domain (registered < 30 days ago)")
        score = max(score, 60)

    # Only when the user asked about this one link: opening links found in an
    # email could use up one-time links or tell the sender the mail was read.
    page_note = None
    if open_page and not OFFLINE:
        findings, page_note = check_page(url)
        for minimum, reason in findings:
            reasons.append(reason)
            score = max(score, minimum)

    # The real destination of a short link is unknown, so never call it High Risk.
    if registered in SHORTENERS:
        reasons.append("URL shortener - destination is hidden")
        score = min(max(score, MEDIUM), HIGH - 1)

    if score < MEDIUM:
        reasons = ["No strong phishing indicators found"] + reasons
        if age:
            reasons.append(f"Domain age: {age // 365} years")
    elif not reasons:
        reasons.append("The model found this URL similar to known phishing URLs")

    if page_note:
        reasons.append(page_note)
    return _risk_label(score), reasons, score
