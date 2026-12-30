import os
import re
import ssl
from functools import wraps
import secrets
import smtplib
from collections import Counter
from email.message import EmailMessage
from datetime import datetime, date, timedelta, timezone

def get_ist_time():
    """Return current time in IST (UTC+5:30) as a timezone-aware datetime."""
    return datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(hours=5, minutes=30)

from urllib.parse import urlparse, urljoin
from dotenv import load_dotenv
from flask import session
from flask import Flask, abort, render_template, redirect, url_for, request, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_wtf.csrf import CSRFProtect, CSRFError
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash, check_password_hash
import joblib
from ml_model import predict_url, load_local_blacklist
from email_scanner import analyze_email
from itsdangerous import BadData, URLSafeTimedSerializer
from features import parse_url, url_parts
from ml_model import set_community_lists
from pdf_report import build_pdf
from pdf_reader import read_pdf
import gmail
from quiz import QUESTIONS
from qr_scanner import read_qr, upi_details
from train import train_model

load_dotenv()

app = Flask(__name__)
_secret_key = os.environ.get("SECRET_KEY")
if not _secret_key:
    print("WARNING: SECRET_KEY not set - using a random key, logins reset on restart.")
    _secret_key = secrets.token_hex(32)
app.config['SECRET_KEY'] = _secret_key
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024      # phone photos of QR codes
app.config['MAX_FORM_MEMORY_SIZE'] = 1024 * 1024
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
if os.environ.get("RENDER"):   # behind Render's HTTPS proxy
    app.config['SESSION_COOKIE_SECURE'] = True
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# Use PostgreSQL on Render (DATABASE_URL), fallback to SQLite locally
_db_url = os.environ.get('DATABASE_URL', 'sqlite:///database.db')
if _db_url.startswith('postgres://'):          # SQLAlchemy requires postgresql://
    _db_url = _db_url.replace('postgres://', 'postgresql://', 1)
app.config['SQLALCHEMY_DATABASE_URI'] = _db_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['WTF_CSRF_TIME_LIMIT'] = None  # tokens don't expire with session

db = SQLAlchemy(app)
csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, storage_uri="memory://")
 
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# ===================== ML MODEL =====================
MODEL_PATH = 'model.pkl'

def get_model():
    if not os.path.exists(MODEL_PATH):
        print("Training model for the first time...")
        return train_model(MODEL_PATH)
    return joblib.load(MODEL_PATH)

ml_model = get_model()

# ===================== MODELS =====================
 
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    email = db.Column(db.String(150), nullable=False)
    password = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(50), default="user")
 
    scans = db.relationship('Scan', backref='user', lazy=True)
 
 
class Scan(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    url = db.Column(db.String(500), nullable=False)
    risk = db.Column(db.String(50))
    score = db.Column(db.Integer)
    time = db.Column(db.DateTime, default=get_ist_time)
    is_reported = db.Column(db.Boolean, default=False)


class ContactMessage(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    email = db.Column(db.String(150), nullable=False)
    message = db.Column(db.Text, nullable=False)
    time = db.Column(db.DateTime, default=get_ist_time)
 
 
class Report(db.Model):
    """A link a user reported. It affects scans only after an admin approves it."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    url = db.Column(db.String(500), nullable=False)
    status = db.Column(db.String(20), default="pending", nullable=False)
    time = db.Column(db.DateTime, default=get_ist_time)
    user = db.relationship('User')


class SafeSite(db.Model):
    """A host the admin trusts, so rules and the model do not flag it."""
    id = db.Column(db.Integer, primary_key=True)
    host = db.Column(db.String(255), unique=True, nullable=False)


# ===================== LOGIN MANAGER =====================
 
@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))
 
 

# ===================== HELPERS =====================

EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')

def is_safe_url(target):
    """Return True only if target is a relative URL on this host."""
    # Browsers read "\\" as "/" and drop tabs and newlines, so neither is allowed.
    if '\\' in target or any(ord(c) < 32 for c in target):
        return False
    try:
        ref_url = urlparse(request.host_url)
        test_url = urlparse(urljoin(request.host_url, target))
    except ValueError:
        return False
    return (
        test_url.scheme in ('http', 'https')
        and ref_url.netloc == test_url.netloc
    )


def is_valid_scan_url(url):
    if not url or len(url) > 500 or any(ord(c) < 32 for c in url):
        return False
    try:
        url.encode()
        parsed = urlparse(url)
        parsed.port   # raises ValueError for a bad port
    except ValueError:
        return False
    return parsed.scheme in ('http', 'https') and bool(parsed.hostname)


# ===================== PHISHING LOGIC =====================

def sync_lists():
    set_community_lists(
        [r.url for r in Report.query.filter_by(status="approved")],
        [s.host for s in SafeSite.query],
    )


def check_url(url, open_page=False):
    sync_lists()
    return predict_url(url, ml_model, open_page)


TIPS = {
    "High Risk": ["Do NOT enter passwords or payment details on this website",
                  "Close the page", "Report the link so others are warned"],
    "Medium Risk": ["Check the spelling of the domain carefully",
                    "Reach the company through its official app or website",
                    "Do not enter sensitive information"],
    "Low Risk": ["Still check the address before signing in",
                 "Use a different password on each site", "Turn on two-factor authentication"],
}


def signed(salt):
    return URLSafeTimedSerializer(app.config['SECRET_KEY'], salt=salt)


def pdf_token(subject, risk, score, reasons):
    """Signed copy of a result, so the PDF can be made without storing anything."""
    return signed('pdf').dumps([subject[:500], risk, score, [r[:300] for r in reasons][:60]])


def save_scan(user_id, url, risk, score):
    db.session.add(Scan(user_id=user_id, url=url, risk=risk, score=score, time=get_ist_time()))
    db.session.commit()


def show_result(url):
    risk, reasons, score = check_url(url, open_page=True)
    save_scan(current_user.id, url, risk, score)
    return render_template('result.html', parts=url_parts(url), url=url, risk=risk, message=reasons, score=score,
                           confidence=min(score, 100), tips=TIPS[risk],
                           token=pdf_token(url, risk, score, reasons))


def move_old_reports():
    """Reports made before approval existed were saved as High Risk scans."""
    for scan in Scan.query.filter_by(is_reported=True).all():
        db.session.add(Report(user_id=scan.user_id, url=scan.url, time=scan.time))
        scan.is_reported = False
    db.session.commit()


# ===================== DATABASE INITIALIZATION =====================
 
# Passwords published in older versions of the README. Never leave them active.
OLD_DEFAULT_PASSWORDS = {"admin": "admin123", "demo": "demo123"}


def _ensure_user(username, role, password):
    """Create the account if a password is configured, and retire old defaults."""
    user = User.query.filter_by(username=username).first()
    if password and len(password) < 8:
        print(f"WARNING: password for '{username}' is shorter than 8 characters - ignored.")
        password = None

    if user is None:
        if password:
            db.session.add(User(username=username, email=f"{username}@phishiq.com",
                                password=generate_password_hash(password), role=role))
        return

    # A configured password always wins, so it can be set or changed later.
    if password:
        user.role = role
        if not check_password_hash(user.password, password):
            user.password = generate_password_hash(password)
    elif check_password_hash(user.password, OLD_DEFAULT_PASSWORDS[username]):
        user.password = generate_password_hash(secrets.token_urlsafe(32))
        print(f"Disabled the old default password of '{username}'.")


def create_default_users():
    _ensure_user("admin", "admin", os.environ.get("ADMIN_PASSWORD"))
    _ensure_user("demo", "user", os.environ.get("DEMO_PASSWORD"))
    db.session.commit()


def initialize_database():
    # db.create_all() is safe to call every time — it only creates tables
    # that don't exist yet. Works for both SQLite and PostgreSQL.
    db.create_all()
    create_default_users()
    move_old_reports()
    print("Database initialized.")
    # Load phishing blacklist ONCE at startup — never blocks individual scans
    load_local_blacklist()
 
 
# ===================== ROUTES =====================

ERROR_PAGES = {
    400: ("Request expired", "Please reload the page and try again."),
    404: ("Page not found", "The page you asked for does not exist or has moved."),
    405: ("Not allowed", "That action is not available from this address."),
    413: ("File too large", "Pasted text must be under 1 MB, and files under 5 MB."),
    429: ("Too many requests", "Please wait a minute and try again."),
    500: ("Something went wrong", "The error is on our side. Please try again."),
}


def error_page(error):
    code = getattr(error, "code", 500)
    title, text = ERROR_PAGES.get(code, ERROR_PAGES[500])
    return render_template("error.html", code=code, title=title, text=text), code


for _code in ERROR_PAGES:
    app.register_error_handler(_code, error_page)
app.register_error_handler(CSRFError, error_page)


@app.before_request
def reject_null_bytes():
    """PostgreSQL cannot store them, and no real form sends them."""
    fields = [*request.args.items(multi=True), *request.form.items(multi=True)]
    if any('\x00' in value for name, value in fields if name != 'email_text'):
        abort(400)


# ===================== SEO =====================

# Set SITE_URL to your own domain once you have one.
SITE_URL = os.environ.get("SITE_URL", "").rstrip("/")
PUBLIC_PAGES = ["home", "quiz", "help_page", "privacy", "contact", "register", "login"]


def site_url():
    return SITE_URL or request.url_root.rstrip("/")


@app.context_processor
def page_context():
    return {"site_url": site_url(), "year": get_ist_time().year}


def text_response(body, mimetype="text/plain"):
    return app.response_class(body, mimetype=mimetype)


@app.route('/robots.txt')
def robots():
    return text_response(f"User-agent: *\nDisallow: /admin\nDisallow: /dashboard\n"
                         f"Disallow: /database\nSitemap: {site_url()}/sitemap.xml\n")


@app.route('/sitemap.xml')
def sitemap():
    urls = "".join(f"<url><loc>{site_url()}{url_for(page)}</loc></url>" for page in PUBLIC_PAGES)
    return text_response('<?xml version="1.0" encoding="UTF-8"?>'
                         '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                         f"{urls}</urlset>", "application/xml")


@app.route('/llms.txt')
def llms():
    return text_response(f"""# PhishIQ
> A student project that checks links and emails for signs of phishing.

- [Home]({site_url()}/): what PhishIQ does
- [Create account]({site_url()}/register): needed to use the scanners
- [Contact]({site_url()}/contact)
""")


@app.route('/favicon.ico')
def favicon():
    return redirect(url_for('static', filename='favicon.svg'), code=301)
 
@app.route('/')
def home():
    total_urls = Scan.query.count()
    blocked_urls = Scan.query.filter_by(risk="High Risk").count()
    safe_urls = Scan.query.filter_by(risk="Low Risk").count()
 
    return render_template('home.html',
                           total_urls=total_urls,
                           blocked_urls=blocked_urls,
                           safe_urls=safe_urls)
 
 
@app.route('/try', methods=['POST'])
@limiter.limit("8 per minute; 60 per hour")
def try_link():
    """The home page demo: no account, nothing saved, and the page is not opened."""
    url = request.form.get('url', '').strip()
    if url and '://' not in url:
        url = 'https://' + url
    if not is_valid_scan_url(url) or '.' not in url:
        return {'error': 'Enter a web address, such as example.com'}, 400
    risk, reasons, score = check_url(url)
    return {'risk': risk, 'score': min(score, 100), 'reasons': reasons[:5], 'parts': url_parts(url)}


@app.route('/help')
def help_page():
    return render_template('help.html')


@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("5 per minute", methods=['POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email    = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        session['typed'] = {'username': username[:150], 'email': email[:150]}

        # --- Input validation ---
        if not username or not email or not password:
            flash("All fields are required.", "danger")
            return redirect(url_for('register'))

        if len(username) > 150 or len(email) > 150:
            flash("Username and email must be at most 150 characters.", "danger")
            return redirect(url_for('register'))

        if not EMAIL_RE.match(email):
            flash("Please enter a valid email address.", "danger")
            return redirect(url_for('register'))

        if username.lower() in OLD_DEFAULT_PASSWORDS:   # reserved: admin, demo
            flash("That username is reserved. Please choose another.", "danger")
            return redirect(url_for('register'))

        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return redirect(url_for('register'))

        if len(password) < 6:
            flash("Password must be at least 6 characters.", "danger")
            return redirect(url_for('register'))

        if User.query.filter_by(username=username).first():
            flash("Username already exists.", "danger")
            return redirect(url_for('register'))

        if User.query.filter_by(email=email).first():
            flash("An account with this email already exists.", "danger")
            return redirect(url_for('register'))

        hashed_password = generate_password_hash(password)
        new_user = User(username=username, email=email, password=hashed_password)
        db.session.add(new_user)
        db.session.commit()

        session['typed'] = {'username': username}
        flash("Account created successfully!", "success")
        return redirect(url_for('login'))

    return render_template('register.html', typed=session.pop('typed', {}), examples=QUESTIONS[:5])
 
 
@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute", methods=['POST'])
def login():

    if current_user.is_authenticated:
        if current_user.role == "admin":
            return redirect(url_for('admin'))
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        # Read next BEFORE checking anything, then validate it
        next_page = request.form.get('next') or request.args.get('next')
        if next_page and not is_safe_url(next_page):
            next_page = None  # ← Fix: reject external redirect targets

        user = User.query.filter_by(username=username).first()
        session['typed'] = {'username': username[:150]}

        if not user:
            flash("User not registered. Please register first.", "danger")
            return redirect(url_for('login', next=next_page))

        if not check_password_hash(user.password, password):
            flash("Incorrect password.", "danger")
            return redirect(url_for('login', next=next_page))

        session.pop('typed', None)
        login_user(user)

        if user.role == "admin":
            flash("Welcome Admin!", "success")
            return redirect(next_page or url_for('admin'))

        flash("Login successful!", "success")
        return redirect(next_page or url_for('dashboard'))

    return render_template('login.html', typed=session.pop('typed', {}), examples=QUESTIONS[:5])


 
@app.route('/dashboard')
@login_required
def dashboard():

    history = Scan.query.filter_by(user_id=current_user.id)\
        .order_by(Scan.id.desc()).limit(5).all()

    total_scans = Scan.query.filter_by(user_id=current_user.id).count()

    # Use IST midnight as today's boundary (server may run in UTC)
    ist_now = get_ist_time()
    today_start = ist_now.replace(hour=0, minute=0, second=0, microsecond=0)
    check_count_today = Scan.query.filter(
        Scan.user_id == current_user.id,
        Scan.time >= today_start
    ).count()

    current_time = get_ist_time().strftime("%I:%M %p")

    return render_template(
        'dashboard.html',
        history=history,
        pagination=None,
        total_scans=total_scans,
        check_count_today=check_count_today,
        current_time=current_time
    )
 
@app.route('/submit', methods=['POST'])
@limiter.limit("20 per minute")
@login_required
def submit():
    url = request.form.get('url', '').strip()

    # --- URL input validation ---
    if not is_valid_scan_url(url):
        flash("Please enter a valid URL starting with http:// or https:// (max 500 characters)", "danger")
        return redirect(url_for('dashboard'))

    return show_result(url)


@app.route('/email-scanner', methods=['GET', 'POST'])
@login_required
@limiter.limit("10 per minute", methods=['POST'])
def email_scanner():
    result, text = None, ''
    if request.method == 'POST':
        upload = request.files.get('eml')
        text = request.form.get('email_text', '')
        name = upload.filename.lower() if upload and upload.filename else ''
        raw, links = (upload.read() if name else text), []
        error = None
        if name and not name.endswith(('.eml', '.txt', '.pdf')):
            error = "Please upload a .eml, .txt or .pdf file."
        elif name.endswith('.pdf'):
            try:
                raw, links = read_pdf(raw)
            except ValueError as problem:
                error = str(problem)
        elif not name and len(raw) > 1024 * 1024:
            error = "Pasted text must be smaller than 1 MB."
        elif not raw.strip():
            error = "Paste the email text or choose a file first."

        if error:
            flash(error, "danger")
        else:
            sync_lists()
            result = analyze_email(raw, ml_model, links, name.endswith('.pdf'))   # never stored
            flash("Email analysed. It was not saved.", "success")

    return show_email(result, text)


def show_email(result, text=''):
    token = None
    if result:
        token = pdf_token(f"Email: {result['subject'] or '(pasted message)'}", result['risk'],
                          result['score'], [result['verdict']]
                          + [f"{label}: {value}" for label, value in result['details']]
                          + [f['text'] for f in result['findings']]
                          + [f"{link['risk']}: {link['url']}" for link in result['links']])
    return render_template('email_scanner.html', result=result, email_text=text, token=token)


# ===================== GMAIL =====================

def gmail_redirect_uri():
    return site_url() + url_for('gmail_callback')


@app.route('/gmail')
@login_required
@limiter.limit("20 per minute")
def gmail_inbox():
    folder = 'spam' if request.args.get('folder') == 'spam' else 'inbox'
    token, messages = gmail.connected(current_user.id), []
    if token:
        try:
            messages = gmail.list_messages(token, folder)
        except gmail.GmailError as error:
            flash(str(error), "danger")
    return render_template('gmail.html', configured=gmail.configured(), connected=bool(token),
                           messages=messages, folder=folder, redirect_uri=gmail_redirect_uri())


@app.route('/gmail/connect', methods=['POST'])
@login_required
def gmail_connect():
    if not gmail.configured():
        abort(404)
    url, session['gmail_state'], session['gmail_verifier'] = gmail.start_sign_in(gmail_redirect_uri())
    return redirect(url)


@app.route('/gmail/callback')
@login_required
def gmail_callback():
    state, verifier = session.pop('gmail_state', None), session.pop('gmail_verifier', None)
    code = request.args.get('code')
    if not state or not secrets.compare_digest(request.args.get('state', '').encode(), state.encode()):
        flash("The Google sign-in expired. Please try again.", "danger")
    elif not code:
        flash("Gmail was not connected.", "danger")
    else:
        try:
            gmail.finish_sign_in(current_user.id, code, verifier, gmail_redirect_uri())
            flash("Gmail connected for up to 1 hour.", "success")
        except gmail.GmailError as error:
            flash(str(error), "danger")
    return redirect(url_for('gmail_inbox'))


@app.route('/gmail/scan/<message_id>', methods=['POST'])
@login_required
@limiter.limit("10 per minute")
def gmail_scan(message_id):
    token = gmail.connected(current_user.id)
    if not token:
        flash("Connect Gmail again to continue.", "danger")
        return redirect(url_for('gmail_inbox'))
    try:
        raw = gmail.fetch_raw(token, message_id)
    except gmail.GmailError as error:
        flash(str(error), "danger")
        return redirect(url_for('gmail_inbox'))
    sync_lists()
    result = analyze_email(raw, ml_model)   # never stored
    flash("Email analysed. It was not saved.", "success")
    return show_email(result)


@app.route('/gmail/disconnect', methods=['POST'])
@login_required
def gmail_disconnect():
    gmail.disconnect(current_user.id)
    flash("Gmail disconnected.", "success")
    return redirect(url_for('gmail_inbox'))


@app.route('/quiz')
def quiz():
    return render_template('quiz.html', questions=QUESTIONS)


@app.route('/report', methods=['GET', 'POST'])
@limiter.limit("10 per minute", methods=['POST'])
@login_required
def report():
    if request.method == 'POST':
        url = request.form.get('url', '').strip()

        if not is_valid_scan_url(url):
            flash("Please enter a valid URL starting with http:// or https:// (max 500 characters)", "danger")
            return redirect(url_for('report'))

        db.session.add(Report(user_id=current_user.id, url=url, time=get_ist_time()))
        db.session.commit()

        flash("Thank you. An admin will review your report.", "success")
        return redirect(url_for('dashboard'))
 
    return render_template('report.html')


@app.route('/database')
@login_required
def database():
 
    page = request.args.get('page', 1, type=int)
    search = request.args.get('search', '').strip()
    risk_filter = request.args.get('risk', '').strip()
    user_filter = request.args.get('user', '').strip()
 
    if current_user.role == "admin":
        query = Scan.query
    else:
        query = Scan.query.filter_by(user_id=current_user.id)
        user_filter = ""
 
    if search:
        query = query.filter(Scan.url.icontains(search, autoescape=True))   # % and _ are literal
 
    if risk_filter:
        query = query.filter(Scan.risk == risk_filter)
 
    if user_filter and current_user.role == "admin":
        query = query.join(User).filter(User.username == user_filter)
 
    scans = query.order_by(Scan.id.desc()).paginate(page=page, per_page=10, error_out=False)
    if page > 1 and not scans.items:     # past the end, for example after clearing scans
        return redirect(url_for('database', page=max(scans.pages, 1), search=search,
                                risk=risk_filter, user=user_filter))
 
    users = User.query.all() if current_user.role == "admin" else []
 
    return render_template(
        'database.html',
        scans=scans,
        search=search,
        risk_filter=risk_filter,
        user_filter=user_filter,
        users=users
    )
 
 
@app.route('/admin')
@login_required
def admin():
 
    if current_user.role != "admin":
        flash("Unauthorized access!", "danger")
        return redirect(url_for('dashboard'))
 
    total_users = User.query.count()
    total_scans = Scan.query.count()
 
    high_risk_count = Scan.query.filter_by(risk="High Risk").count()
    medium_risk_count = Scan.query.filter_by(risk="Medium Risk").count()
    low_risk_count = Scan.query.filter_by(risk="Low Risk").count()
 
    high_risk_urls = Scan.query.filter_by(risk="High Risk")\
        .order_by(Scan.id.desc()).limit(10).all()
 
    today = get_ist_time().date()
    days = [today - timedelta(days=n) for n in range(13, -1, -1)]
    since = datetime.combine(days[0], datetime.min.time())
    per_day = Counter(s.time.date() for s in Scan.query.filter(Scan.time >= since) if s.time)

    domains = Counter()
    for scan in Scan.query.filter_by(risk="High Risk").order_by(Scan.id.desc()).limit(2000):
        try:
            domain = parse_url(scan.url)[3]
        except ValueError:
            continue
        if domain:
            domains[domain] += 1

    return render_template('admin.html',
                           daily=[(day.strftime('%d %b'), per_day[day]) for day in days],
                           top_domains=domains.most_common(8),
                           total_users=total_users,
                           total_scans=total_scans,
                           high_risk_count=high_risk_count,
                           medium_risk_count=medium_risk_count,
                           low_risk_count=low_risk_count,
                           high_risk_urls=high_risk_urls)
 
 
@app.route('/admin/messages')
@login_required
def admin_messages():
    if current_user.role != "admin":
        flash("Unauthorized access!", "danger")
        return redirect(url_for('dashboard'))
 
    messages = ContactMessage.query.order_by(ContactMessage.id.desc()).all()
 
    return render_template('admin_messages.html', messages=messages)
 
 
@app.route('/admin/reported')
@login_required
def admin_reported():
    if current_user.role != "admin":
        flash("Unauthorized access!", "danger")
        return redirect(url_for('dashboard'))
 
    reports = Report.query.order_by(Report.id.desc()).limit(200).all()
    return render_template('admin_reported.html', reports=reports)


@app.route('/contact', methods=['GET', 'POST'])
@limiter.limit("5 per minute", methods=['POST'])
def contact():
    if request.method == 'POST':
        name    = request.form.get('name', '').strip()
        email   = request.form.get('email', '').strip()
        message = request.form.get('message', '').strip()

        if not name or not email or not message:
            flash("All fields are required.", "danger")
            return redirect(url_for('contact'))

        if len(name) > 150 or len(email) > 150 or len(message) > 5000:
            flash("Name and email can be 150 characters, the message 5000.", "danger")
            return redirect(url_for('contact'))

        if not EMAIL_RE.match(email):
            flash("Please enter a valid email address.", "danger")
            return redirect(url_for('contact'))

        new_message = ContactMessage(
            name=name,
            email=email,
            message=message,
            time=get_ist_time()
        )
 
        db.session.add(new_message)
        db.session.commit()
 
        flash("Message sent successfully!", "success")
        return redirect(url_for('contact'))
 
    return render_template('contact.html')
 
 
@app.route('/delete_scan/<int:scan_id>', methods=['POST'])
@login_required
def delete_scan(scan_id):
    scan = db.session.get(Scan, scan_id)
    if scan is None or (current_user.role != "admin" and scan.user_id != current_user.id):
        flash("Scan not found.", "danger")
        return redirect(url_for('database'))
    db.session.delete(scan)
    db.session.commit()
 
    flash("Scan deleted successfully.", "success")
    return redirect(url_for('database'))
 
 
@app.route('/delete_message/<int:msg_id>', methods=['POST'])
@login_required
def delete_message(msg_id):
    if current_user.role != "admin":
        return redirect(url_for('dashboard'))
 
    message = db.session.get(ContactMessage, msg_id)
    if message is None:
        flash("Message not found.", "danger")
        return redirect(url_for('admin_messages'))
    db.session.delete(message)
    db.session.commit()
 
    flash("Message deleted successfully.", "success")
    return redirect(url_for('admin_messages'))
 
 
@app.route('/logout')
@login_required
def logout():
    gmail.disconnect(current_user.id)
    logout_user()
    session.clear()
    return redirect(url_for('login'))
 
# ===================== ADMIN ACTIONS =====================

def admin_only(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user.role != "admin":
            abort(404)
        return view(*args, **kwargs)
    return login_required(wrapped)


@app.route('/admin/reports/<int:report_id>/<any(approve, reject, delete):action>', methods=['POST'])
@admin_only
def review_report(report_id, action):
    report = db.get_or_404(Report, report_id)
    if action == "delete":
        db.session.delete(report)
    else:
        report.status = "approved" if action == "approve" else "rejected"
    db.session.commit()
    flash(f"Report {action.rstrip('e')}ed.", "success")
    return redirect(url_for('admin_reported'))


@app.route('/admin/safe-sites', methods=['GET', 'POST'])
@admin_only
def safe_sites():
    if request.method == 'POST':
        value = request.form.get('host', '').strip().lower()
        try:
            host = parse_url(value)[1]
        except ValueError:
            host = ''
        if not re.fullmatch(r'[a-z0-9-]+(\.[a-z0-9-]+)+', host) or len(host) > 255:
            flash("Enter a host name such as phishiq.onrender.com", "danger")
        elif SafeSite.query.filter_by(host=host).first():
            flash("That site is already on the list.", "danger")
        else:
            db.session.add(SafeSite(host=host))
            db.session.commit()
            flash(f"{host} added to the safe list.", "success")
        return redirect(url_for('safe_sites'))
    return render_template('admin_safe_sites.html', sites=SafeSite.query.order_by(SafeSite.host).all())


@app.route('/admin/safe-sites/<int:site_id>/delete', methods=['POST'])
@admin_only
def delete_safe_site(site_id):
    db.session.delete(db.get_or_404(SafeSite, site_id))
    db.session.commit()
    flash("Removed from the safe list.", "success")
    return redirect(url_for('safe_sites'))


@app.route('/admin/users')
@admin_only
def admin_users():
    return render_template('admin_users.html', users=User.query.order_by(User.id).all())


@app.route('/admin/users/<int:user_id>/reset-link', methods=['POST'])
@admin_only
def admin_reset_link(user_id):
    user = db.get_or_404(User, user_id)
    link = site_url() + url_for('reset_password', token=reset_token(user))
    return render_template('admin_users.html', users=User.query.order_by(User.id).all(),
                           reset_url=link, link_user=user)


# ===================== ACCOUNT =====================

def reset_token(user):
    # Part of the password hash is included, so a link works only once.
    return signed('reset').dumps([user.id, user.password[-16:]])


def read_user_token(salt, token, max_age=None):
    try:
        user_id, tail = signed(salt).loads(token, max_age=max_age)
    except (BadData, ValueError, TypeError):
        return None
    user = db.session.get(User, user_id)
    return user if user and user.password[-16:] == tail else None


def send_mail(to, subject, body):
    message = EmailMessage()
    message['From'] = os.environ.get('SMTP_FROM') or os.environ['SMTP_USER']
    message['To'], message['Subject'] = to, subject
    message.set_content(body)
    with smtplib.SMTP(os.environ['SMTP_HOST'], int(os.environ.get('SMTP_PORT', 587)), timeout=10) as smtp:
        smtp.starttls(context=ssl.create_default_context())
        smtp.login(os.environ['SMTP_USER'], os.environ['SMTP_PASSWORD'])
        smtp.send_message(message)


def mail_configured():
    # SITE_URL is required so a forged Host header cannot change the emailed link.
    return bool(SITE_URL and all(os.environ.get(k) for k in ('SMTP_HOST', 'SMTP_USER', 'SMTP_PASSWORD')))


@app.route('/forgot-password', methods=['GET', 'POST'])
@limiter.limit("3 per minute", methods=['POST'])
def forgot_password():
    if request.method == 'POST' and mail_configured():
        user = User.query.filter_by(email=request.form.get('email', '').strip()).first()
        if user:
            try:
                send_mail(user.email, "Reset your PhishIQ password",
                          f"Open this link within 1 hour:\n{SITE_URL}"
                          f"{url_for('reset_password', token=reset_token(user))}\n")
            except (OSError, smtplib.SMTPException) as error:
                print(f"Reset email failed: {error}")
        flash("If that email has an account, a reset link has been sent.", "success")
        return redirect(url_for('login'))
    return render_template('forgot_password.html', can_email=mail_configured())


@app.route('/reset-password/<token>', methods=['GET', 'POST'])
@limiter.limit("5 per minute", methods=['POST'])
def reset_password(token):
    user = read_user_token('reset', token, max_age=3600)
    if user is None:
        flash("That reset link is invalid or has expired.", "danger")
        return redirect(url_for('forgot_password'))
    if request.method == 'POST' and set_new_password(user):
        return redirect(url_for('login'))
    return render_template('reset_password.html')


def set_new_password(user):
    password = request.form.get('password', '')
    if len(password) < (8 if user.role == "admin" else 6):
        flash(f"Password must be at least {8 if user.role == 'admin' else 6} characters.", "danger")
    elif password != request.form.get('confirm_password', ''):
        flash("Passwords do not match.", "danger")
    else:
        user.password = generate_password_hash(password)
        db.session.commit()
        flash("Password changed.", "success")
        return True
    return False


@app.route('/account', methods=['GET', 'POST'])
@login_required
@limiter.limit("10 per minute", methods=['POST'])
def account():
    if request.method == 'POST':
        if not check_password_hash(current_user.password, request.form.get('current_password', '')):
            flash("Your current password is not correct.", "danger")
        else:
            set_new_password(current_user)
        return redirect(url_for('account'))
    api_token = signed('api').dumps([current_user.id, current_user.password[-16:]])
    return render_template('account.html', api_token=api_token)


@app.route('/history/clear', methods=['POST'])
@login_required
def clear_history():
    count = Scan.query.filter_by(user_id=current_user.id).delete()
    db.session.commit()
    flash(f"Deleted {count} of your scans.", "success")
    return redirect(url_for('database'))


@app.route('/privacy')
def privacy():
    return render_template('privacy.html')


# ===================== QR, PDF, EXTENSION API =====================

@app.route('/qr-scanner', methods=['GET', 'POST'])
@login_required
@limiter.limit("15 per minute", methods=['POST'])
def qr_scanner():
    text, upi = None, None
    if request.method == 'POST':
        upload = request.files.get('image')
        if not upload or not upload.filename:
            flash("Choose a picture of a QR code first.", "danger")
        else:
            try:
                text = read_qr(upload.read())
                if text is None:
                    flash("No QR code found. Try a sharper, closer picture.", "danger")
            except ValueError as error:
                flash(str(error), "danger")
        if text:
            link = text if '://' in text else f"https://{text}" if text.lower().startswith('www.') else text
            if is_valid_scan_url(link):
                return show_result(link)
            upi = upi_details(text)
            flash("QR code read.", "success")
    return render_template('qr_scanner.html', text=text, upi=upi)


@app.route('/report-pdf', methods=['POST'])
@login_required
def report_pdf():
    try:
        subject, risk, score, reasons = signed('pdf').loads(request.form.get('token', ''), max_age=86400)
    except BadData:
        abort(400)
    pdf = build_pdf(subject, risk, score, reasons, get_ist_time().strftime('%d-%m-%Y %I:%M %p IST'))
    return app.response_class(pdf, mimetype='application/pdf', headers={
        'Content-Disposition': 'attachment; filename="phishiq-report.pdf"'})


@app.route('/api/check', methods=['POST', 'OPTIONS'])
@csrf.exempt                       # authenticated by token, never by cookie
@limiter.limit("30 per minute", methods=['POST'])
def api_check():
    headers = {'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'POST',
               'Access-Control-Allow-Headers': 'Authorization, Content-Type'}
    if request.method == 'OPTIONS':
        return '', 204, headers
    token = request.headers.get('Authorization', '').removeprefix('Bearer ').strip()
    user = read_user_token('api', token)
    if user is None:
        return {'error': 'Invalid token'}, 401, headers
    data = request.get_json(silent=True)
    url = data.get('url') if isinstance(data, dict) else None
    if not isinstance(url, str) or not is_valid_scan_url(url.strip()):
        return {'error': 'Send a valid http or https URL (max 500 characters)'}, 400, headers
    url = url.strip()
    risk, reasons, score = check_url(url)
    save_scan(user.id, url, risk, score)
    return {'url': url, 'risk': risk, 'score': score, 'reasons': reasons}, 200, headers


# ===================== RUN =====================
 
if __name__ == '__main__':
    with app.app_context():
        initialize_database()
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")

