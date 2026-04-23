import re, socket, difflib, math, base64, time, os
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import numpy as np
import joblib
import tldextract
from urllib.parse import urlparse
from datetime import datetime, timezone, timedelta

import requests
from dotenv import load_dotenv

load_dotenv()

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
        params  = {"q": f"page.url:{url}", "size": 1}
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


# ===================== FEATURES =====================

FEATURE_NAMES = [
    'url_length', 'has_ip', 'has_at', 'is_https',
    'is_shortener', 'dot_count', 'has_hyphen',
    'suspicious_tld', 'brand_spoof', 'has_keywords',
    'domain_resolves', 'domain_age_days',
    'has_many_digits', 'is_random_domain',
    'too_many_subdomains', 'has_double_slash',
    'has_port', 'is_long_domain',
    'has_hex', 'has_punycode'
]

SHORTENERS      = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'cutt.ly', 'rb.gy']
BRAND_NAMES     = ['paypal', 'amazon', 'google', 'facebook',
                   'instagram', 'bankofindia', 'sbi', 'icici',
                   'apple', 'microsoft', 'netflix', 'twitter']
SUSPICIOUS_TLDS = ['xyz', 'top', 'loan', 'club', 'tk', 'ml', 'ga', 'cf', 'gq']
KEYWORDS        = ['verify', 'update', 'secure', 'account', 'bank', 'password', 'signin']


def calc_entropy(text):
    if not text:
        return 0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _resolve_domain(domain: str, timeout: float = 2.0) -> bool:
    """
    DNS lookup with a hard wall-clock timeout.
    Runs in a daemon thread so the Flask request thread is never blocked.
    """
    resolved = [False]

    def _lookup():
        try:
            socket.gethostbyname(domain)
            resolved[0] = True
        except Exception:
            pass

    t = threading.Thread(target=_lookup, daemon=True)
    t.start()
    t.join(timeout)
    return resolved[0]


def _get_domain_age(domain: str, timeout: float = 4.0) -> int:
    """
    WHOIS domain age with a hard wall-clock timeout.
    Returns age in days, or 0 if WHOIS is unavailable / times out.
    """
    result = [0]

    def _lookup():
        try:
            import whois
            from dateutil import parser as date_parser
            info = whois.whois(domain)
            cd = info.creation_date
            if isinstance(cd, list):
                cd = cd[0]
            if isinstance(cd, str):
                cd = date_parser.parse(cd)
            if cd:
                # Timezone-aware comparison
                now = datetime.now(cd.tzinfo) if cd.tzinfo else datetime.now()
                result[0] = max((now - cd).days, 0)
        except Exception:
            pass

    t = threading.Thread(target=_lookup, daemon=True)
    t.start()
    t.join(timeout)
    return result[0]


def extract_features(url: str) -> np.ndarray:
    url       = url.strip()
    extracted = tldextract.extract(url)
    parsed    = urlparse(url)
    domain    = f"{extracted.domain}.{extracted.suffix}"

    url_length     = len(url)
    has_ip         = 1 if re.match(r'^https?://\d+\.\d+\.\d+\.\d+', url) else 0
    has_at         = 1 if '@' in parsed.netloc else 0
    is_https       = 1 if url.lower().startswith("https") else 0
    is_shortener   = 1 if any(s in domain.lower() for s in SHORTENERS) else 0
    dot_count      = url.count('.')
    has_hyphen     = 1 if extracted.domain.count('-') >= 2 else 0
    suspicious_tld = 1 if extracted.suffix in SUSPICIOUS_TLDS else 0

    brand_spoof = 0
    for brand in BRAND_NAMES:
        if brand in extracted.subdomain.lower():
            brand_spoof = 1
            break
        sim = difflib.SequenceMatcher(None, extracted.domain.lower(), brand).ratio()
        if sim > 0.8 and extracted.domain.lower() != brand:
            brand_spoof = 1
            break

    digits              = sum(c.isdigit() for c in extracted.domain)
    digit_ratio         = digits / max(len(extracted.domain), 1)
    has_many_digits     = 1 if digit_ratio > 0.3 else 0
    domain_entropy      = calc_entropy(extracted.domain)
    is_random_domain    = 1 if domain_entropy > 3.5 else 0
    subdomain_count     = len(extracted.subdomain.split('.')) if extracted.subdomain else 0
    too_many_subdomains = 1 if subdomain_count >= 3 else 0
    has_double_slash    = 1 if '//' in parsed.path else 0
    has_port            = 1 if parsed.port else 0
    is_long_domain      = 1 if len(extracted.domain) > 20 else 0
    has_hex             = 1 if '%' in url else 0
    has_punycode        = 1 if 'xn--' in url.lower() else 0
    has_keywords        = 1 if any(w in extracted.domain.lower() for w in KEYWORDS) else 0

    # Non-blocking: DNS (2s timeout) and WHOIS (4s timeout) run in daemon threads
    domain_resolves = 1 if _resolve_domain(domain, timeout=2.0) else 0
    domain_age_days = _get_domain_age(domain, timeout=4.0)

    return np.array([[
        url_length, has_ip, has_at, is_https, is_shortener,
        dot_count, has_hyphen, suspicious_tld, brand_spoof,
        has_keywords, domain_resolves, domain_age_days,
        has_many_digits, is_random_domain, too_many_subdomains,
        has_double_slash, has_port, is_long_domain,
        has_hex, has_punycode
    ]], dtype=float)


# ===================== TRAIN MODEL =====================

def train_model(save_path='model.pkl'):
    from sklearn.ensemble import GradientBoostingClassifier
    from sklearn.model_selection import train_test_split, StratifiedKFold, cross_validate
    from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
    import pandas as pd

    print("=" * 55)
    print("  PhishIQ — Model Training with Cross-Validation")
    print("=" * 55)

    try:
        df = pd.read_csv('dataset_phishing.csv')
        df['label'] = df['status'].map({'phishing': 1, 'legitimate': 0})

        # Map pre-extracted features
        feat_df = pd.DataFrame({
            'url_length':         df['length_url'],
            'has_ip':             df['ip'],
            'has_at':             df['nb_at'].apply(lambda x: 1 if x > 0 else 0),
            'is_https':           df['https_token'].apply(lambda x: 0 if x == 1 else 1),
            'is_shortener':       df['shortening_service'],
            'dot_count':          df['nb_dots'],
            'has_hyphen':         df['nb_hyphens'].apply(lambda x: 1 if x >= 2 else 0),
            'suspicious_tld':     df['suspecious_tld'],
            'brand_spoof':        df['domain_in_brand'],
            'has_keywords':       df['phish_hints'],
            'domain_resolves':    df['whois_registered_domain'],
            'domain_age_days':    df['domain_age'].apply(lambda x: max(x, 0)),
            'has_many_digits':    df['ratio_digits_host'].apply(lambda x: 1 if x > 0.3 else 0),
            'is_random_domain':   df['random_domain'],
            'too_many_subdomains':df['nb_subdomains'].apply(lambda x: 1 if x >= 3 else 0),
            'has_double_slash':   df['nb_dslash'].apply(lambda x: 1 if x > 0 else 0),
            'has_port':           df['port'],
            'is_long_domain':     df['length_hostname'].apply(lambda x: 1 if x > 20 else 0),
            'has_hex':            df['nb_percent'].apply(lambda x: 1 if x > 0 else 0),
            'has_punycode':       df['punycode'],
        })

        X = feat_df[FEATURE_NAMES].values
        y = df['label'].values

        counts = df['status'].value_counts()
        print(f"\n📊 Dataset: {len(df)} samples")
        print(f"   Legitimate : {counts.get('legitimate', 0)} (50%)")
        print(f"   Phishing   : {counts.get('phishing', 0)} (50%)")

    except FileNotFoundError:
        raise FileNotFoundError(
            "dataset_phishing.csv not found!\n"
            "Download from: https://www.kaggle.com/datasets/shashwatwork/web-page-phishing-detection-dataset"
        )

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    model = GradientBoostingClassifier(
        n_estimators=200, learning_rate=0.1,
        max_depth=5, random_state=42
    )

    # ── Cross-validation ─────────────────────────────────────────
    print(f"\n🔁 Running 5-Fold Cross-Validation...")
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_results = cross_validate(
        model, X_train, y_train, cv=cv,
        scoring=['accuracy', 'f1', 'roc_auc', 'precision', 'recall']
    )
    print(f"   Accuracy  : {cv_results['test_accuracy'].mean():.4f} ± {cv_results['test_accuracy'].std():.4f}")
    print(f"   Precision : {cv_results['test_precision'].mean():.4f} ± {cv_results['test_precision'].std():.4f}")
    print(f"   Recall    : {cv_results['test_recall'].mean():.4f} ± {cv_results['test_recall'].std():.4f}")
    print(f"   F1 Score  : {cv_results['test_f1'].mean():.4f} ± {cv_results['test_f1'].std():.4f}")
    print(f"   ROC-AUC   : {cv_results['test_roc_auc'].mean():.4f} ± {cv_results['test_roc_auc'].std():.4f}")

    if cv_results['test_accuracy'].std() > 0.02:
        print("\n  ⚠️  WARNING: High variance — possible overfitting!")
    else:
        print("\n  ✅ Low variance — model is stable.")

    # ── Final training ────────────────────────────────────────────
    print("\n🚀 Training final model...")
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    print("\n📋 Classification Report:")
    print(classification_report(y_test, y_pred, target_names=['Legitimate', 'Phishing']))

    tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
    print(f"🔍 False Positive Rate : {fp/(fp+tn)*100:.2f}% (legit flagged as phishing)")
    print(f"   False Negative Rate : {fn/(fn+tp)*100:.2f}% (phishing missed)")
    print(f"   ROC-AUC             : {roc_auc_score(y_test, y_prob):.4f}")

    joblib.dump(model, save_path)
    print(f"\n✅ Model saved to '{save_path}'")
    print("=" * 55)
    return model


# ===================== PREDICT =====================

def predict_url(url: str, model) -> tuple:
    """
    Optimized detection pipeline — fastest checks first, then parallel I/O.

    Layer 1.5 → Brand in subdomain           (pure CPU, <1ms)
    Layer 2   → Local Blacklist 700K+ URLs   (O(1) set lookup, <1ms)
    Layer 2.3 → OpenPhish cached feed        (O(1) set lookup, <1ms)
    Layer 2.5 → GSB + URLScan + VirusTotal   (PARALLEL, ≤8s total)
    Layer 3   → ML Model fallback            (CPU, ~50ms)
    """

    # ── Layer 1.5 — Brand in subdomain ───────────────────────────
    ext = tldextract.extract(url)
    for brand in BRAND_NAMES:
        if brand in ext.subdomain.lower():
            feature_dict = dict(zip(FEATURE_NAMES, [0] * len(FEATURE_NAMES)))
            feature_dict['brand_spoof'] = 1
            return "High Risk", 90, feature_dict, True

    # ── Layer 2 — Local Blacklist (O(1), always instant) ─────────
    if check_local_blacklist(url):
        feature_dict = dict(zip(FEATURE_NAMES, [0] * len(FEATURE_NAMES)))
        return "High Risk", 98, feature_dict, True

    # ── Layer 2.3 — OpenPhish (cached set, always instant) ───────
    if check_openphish(url):
        feature_dict = dict(zip(FEATURE_NAMES, [0] * len(FEATURE_NAMES)))
        return "High Risk", 96, feature_dict, True

    # ── Layer 2.5 — External APIs run IN PARALLEL ─────────────────
    # All three fire simultaneously; we return as soon as any one
    # reports malicious — cancelling the others (best-effort).
    _API_SCORE = {
        "gsb":       (check_google_safe_browsing, 100),
        "urlscan":   (check_urlscan,              95),
        "virustotal":(check_virustotal,            97),
    }

    future_to_meta = {
        _API_EXECUTOR.submit(fn, url): (name, score)
        for name, (fn, score) in _API_SCORE.items()
    }

    try:
        for future in as_completed(future_to_meta, timeout=8):
            name, score = future_to_meta[future]
            try:
                if future.result():
                    # Cancel remaining futures (best-effort — may already be running)
                    for f in future_to_meta:
                        f.cancel()
                    feature_dict = dict(zip(FEATURE_NAMES, [0] * len(FEATURE_NAMES)))
                    return "High Risk", score, feature_dict, True
            except Exception:
                pass
    except Exception:
        # Timeout or pool error — fall through to ML model
        pass

    # ── Layer 3 — ML Model (fallback for unknown / zero-day URLs) ─
    features = extract_features(url)
    prob     = model.predict_proba(features)[0][1]
    score    = int(prob * 100)

    # URL shorteners: destination is unknown without following the redirect.
    # Cap at Medium Risk to prevent false High Risk on valid links (bit.ly, tinyurl, etc.)
    if any(s in ext.domain.lower() + '.' + ext.suffix.lower() for s in SHORTENERS):
        prob = min(prob, 0.74)   # cap probability → never High Risk
        score = min(score, 74)

    if prob >= 0.75:
        risk = "High Risk"
    elif prob >= 0.40:
        risk = "Medium Risk"
    else:
        risk = "Low Risk"

    feature_dict = dict(zip(FEATURE_NAMES, features[0].tolist()))
    return risk, score, feature_dict, False