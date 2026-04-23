import os
import re
from datetime import datetime, date, timedelta, timezone

def get_ist_time():
    """Return current time in IST (UTC+5:30) as a timezone-aware datetime."""
    return datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(hours=5, minutes=30)

from urllib.parse import urlparse, urljoin
from dotenv import load_dotenv
from flask import session
from flask import Flask, render_template, redirect, url_for, request, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
import joblib
from ml_model import predict_url, train_model, load_local_blacklist

load_dotenv()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get("SECRET_KEY", "supersecretkey")

# Use PostgreSQL on Render (DATABASE_URL), fallback to SQLite locally
_db_url = os.environ.get('DATABASE_URL', 'sqlite:///database.db')
if _db_url.startswith('postgres://'):          # SQLAlchemy requires postgresql://
    _db_url = _db_url.replace('postgres://', 'postgresql://', 1)
app.config['SQLALCHEMY_DATABASE_URI'] = _db_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['WTF_CSRF_TIME_LIMIT'] = None  # tokens don't expire with session

db = SQLAlchemy(app)
csrf = CSRFProtect(app)
 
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
 
 
# ===================== LOGIN MANAGER =====================
 
@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))
 
 

# ===================== HELPERS =====================

EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')

def is_safe_url(target):
    """Return True only if target is a relative URL on this host."""
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return (
        test_url.scheme in ('http', 'https')
        and ref_url.netloc == test_url.netloc
    )


# ===================== PHISHING LOGIC =====================

def check_url(url):
    risk, score, features, is_api_hit = predict_url(url, ml_model)

    # API-layer hits — return immediately with the single correct reason.
    if is_api_hit:
        API_REASONS = {
            100: "Flagged by Google Safe Browsing as malicious",
            98:  "Found in local blacklist (malicious_phish / PhishTank)",   # 🆕
            97:  "Flagged by VirusTotal (3+ engines) as malicious",
            96:  "Found in OpenPhish community phishing database",
            95:  "Flagged by URLScan.io as malicious",
            90:  "Brand name found in subdomain — possible spoofing",
        }

        reason = API_REASONS.get(score, "Flagged by security API")
        return risk, [reason], score


    # ML model path — build reasons from actual extracted features
    reasons = []
    if features['has_ip']:               reasons.append("IP address used instead of domain")
    if features['has_at']:               reasons.append("Contains @ symbol")
    if not features['is_https']:         reasons.append("Not using HTTPS")
    if features['is_shortener']:         reasons.append("URL shortener — destination URL is masked")
    if features['dot_count'] > 3:        reasons.append("Too many subdomains")
    if features['has_hyphen']:           reasons.append("Hyphenated domain")
    if features['brand_spoof']:          reasons.append("Possible brand spoofing")
    if features['suspicious_tld']:       reasons.append("Suspicious top-level domain")
    if features['has_keywords']:         reasons.append("Contains phishing keywords")
    if not features['domain_resolves']:  reasons.append("Domain does not resolve")
    # Only flag as new domain if WHOIS succeeded (age > 0) — 0 means WHOIS timed out
    if 0 < features['domain_age_days'] < 30: reasons.append("Very new domain (registered < 30 days ago)")

    if not reasons:
        reasons.append("No suspicious indicators found")
        reasons.append("Domain appears legitimate")
        reasons.append(f"Domain age: {int(features['domain_age_days'] // 365)} years")

    return risk, reasons, score


 
# ===================== DATABASE INITIALIZATION =====================
 
def create_demo_users():
    if not User.query.filter_by(username="admin").first():
        admin_user = User(
            username="admin",
            email="admin@phishiq.com",
            password=generate_password_hash("admin123"),
            role="admin"
        )
        db.session.add(admin_user)
 
    if not User.query.filter_by(username="demo").first():
        demo_user = User(
            username="demo",
            email="demo@phishiq.com",
            password=generate_password_hash("demo123"),
            role="user"
        )
        db.session.add(demo_user)
 
    db.session.commit()
 
 
def initialize_database():
    # db.create_all() is safe to call every time — it only creates tables
    # that don't exist yet. Works for both SQLite and PostgreSQL.
    db.create_all()
    create_demo_users()   # only inserts if users don't already exist
    print("Database initialized.")
    # Load phishing blacklist ONCE at startup — never blocks individual scans
    load_local_blacklist()
 
 
# ===================== ROUTES =====================
 
@app.route('/')
def home():
    total_urls = Scan.query.count()
    blocked_urls = Scan.query.filter_by(risk="High Risk").count()
    safe_urls = Scan.query.filter_by(risk="Low Risk").count()
 
    return render_template('home.html',
                           total_urls=total_urls,
                           blocked_urls=blocked_urls,
                           safe_urls=safe_urls)
 
 
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email    = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        # --- Input validation ---
        if not username or not email or not password:
            flash("All fields are required.", "danger")
            return redirect(url_for('register'))

        if not EMAIL_RE.match(email):
            flash("Please enter a valid email address.", "danger")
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

        flash("Account created successfully!", "success")
        return redirect(url_for('login'))

    return render_template('register.html')
 
 
@app.route('/login', methods=['GET', 'POST'])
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

        if not user:
            flash("User not registered. Please register first.", "danger")
            return redirect(url_for('login', next=next_page))

        if not check_password_hash(user.password, password):
            flash("Incorrect password.", "danger")
            return redirect(url_for('login', next=next_page))

        login_user(user)

        if user.role == "admin":
            flash("Welcome Admin!", "success")
            return redirect(next_page or url_for('admin'))

        flash("Login successful!", "success")
        return redirect(next_page or url_for('dashboard'))

    return render_template("login.html") 


 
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
@login_required
def submit():
    url = request.form.get('url', '').strip()

    # --- URL input validation ---
    parsed_url = urlparse(url)
    if not url or parsed_url.scheme not in ('http', 'https') or not parsed_url.netloc:
        flash("Please enter a valid URL starting with http:// or https://", "danger")
        return redirect(url_for('dashboard'))

    risk, reasons, score = check_url(url)
 
    if risk == "High Risk":
        tips = [
            "Do NOT enter credentials on this website",
            "Report this URL immediately",
            "Avoid sharing personal information",
            "Close the page immediately"
        ]
    elif risk == "Medium Risk":
        tips = [
            "Verify domain spelling carefully",
            "Check SSL certificate details",
            "Avoid entering sensitive information"
        ]
    else:
        tips = [
            "Always verify website authenticity",
            "Use strong passwords",
            "Enable 2-Factor Authentication"
        ]
 
    new_scan = Scan(
        user_id=current_user.id,
        url=url,
        risk=risk,
        score=score,
        time=get_ist_time()
    )

    db.session.add(new_scan)
    db.session.commit()
 
    confidence = min(score, 100)
 
    return render_template(
        'result.html',
        url=url,
        risk=risk,
        message=reasons,
        score=score,
        confidence=confidence,
        tips=tips
    )
 
 
@app.route('/report', methods=['GET', 'POST'])
@login_required
def report():
    if request.method == 'POST':
        url = request.form.get('url', '').strip()

        parsed_url = urlparse(url)
        if not url or parsed_url.scheme not in ('http', 'https') or not parsed_url.netloc:
            flash("Please enter a valid URL starting with http:// or https://", "danger")
            return redirect(url_for('report'))

        new_report = Scan(
            user_id=current_user.id,
            url=url,
            risk="High Risk",
            score=90,
            time=get_ist_time(),
            is_reported=True
        )

        db.session.add(new_report)
        db.session.commit()
 
        flash("URL reported successfully!", "success")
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
        query = query.filter(Scan.url.ilike(f"%{search}%"))
 
    if risk_filter:
        query = query.filter(Scan.risk == risk_filter)
 
    if user_filter and current_user.role == "admin":
        query = query.join(User).filter(User.username == user_filter)
 
    scans = query.order_by(Scan.id.desc()).paginate(page=page, per_page=10)
 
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
 
    return render_template('admin.html',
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
 
    reports = Scan.query.filter_by(is_reported=True).order_by(Scan.id.desc()).all()
 
    return render_template('admin_reported.html', reports=reports)
 
 
@app.route('/contact', methods=['GET', 'POST'])
def contact():
    if request.method == 'POST':
        name    = request.form.get('name', '').strip()
        email   = request.form.get('email', '').strip()
        message = request.form.get('message', '').strip()

        if not name or not email or not message:
            flash("All fields are required.", "danger")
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
 
    if current_user.role != "admin":
        return redirect(url_for('dashboard'))
 
    scan = db.session.get(Scan, scan_id)
    if scan is None:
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
    logout_user()
    session.clear()
    return redirect(url_for('login'))
 
# ===================== RUN =====================
 
if __name__ == '__main__':
    with app.app_context():
        initialize_database()
    app.run(debug=True)

