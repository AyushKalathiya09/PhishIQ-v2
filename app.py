import os
import re
from datetime import datetime
from flask import session
from flask import Flask, render_template, redirect, url_for, request, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
import tldextract
import whois
import difflib
import socket
 
# ===================== APP CONFIG =====================
 
app = Flask(__name__)
app.config['SECRET_KEY'] = 'supersecretkey'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
 
db = SQLAlchemy(app)
 
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
 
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
    time = db.Column(db.String(100))
 
 
class ContactMessage(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    email = db.Column(db.String(150), nullable=False)
    message = db.Column(db.Text, nullable=False)
    time = db.Column(db.String(100))
 
 
# ===================== LOGIN MANAGER =====================
 
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))
 
 
# ===================== PHISHING LOGIC =====================
 
def check_url(url):
    score = 0
    reasons = []
 
    url = url.strip()
 
    if len(url) > 75:
        score += 15
        reasons.append("Very long URL")
 
    if re.match(r'^https?://\d+\.\d+\.\d+\.\d+', url):
        score += 40
        reasons.append("IP address used instead of domain")
 
    if '@' in url:
        score += 25
        reasons.append("Contains @ symbol")
 
    if not url.lower().startswith("https"):
        score += 25
        reasons.append("Not using HTTPS")
 
    shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'cutt.ly']
    if any(s in url.lower() for s in shorteners):
        score += 40
        reasons.append("URL Shortener detected")

    extracted = tldextract.extract(url)
    domain = f"{extracted.domain}.{extracted.suffix}"

    if url.count('.') > 3:
        score += 20
        reasons.append("Too many subdomains")

    if '-' in extracted.domain:
        score += 15
        reasons.append("Hyphenated domain")
 
    trusted_domains = ["paypal", "amazon", "google", "facebook",
                       "instagram", "bankofindia", "sbi", "icici"]
 
    for brand in trusted_domains:
        similarity = difflib.SequenceMatcher(None, extracted.domain, brand).ratio()
        if similarity > 0.8 and extracted.domain != brand:
            score += 50
            reasons.append(f"Possible spoofing of {brand}")
            break
 
    suspicious_tlds = ['xyz', 'top', 'loan', 'club', 'info', 'tk', 'ml', 'ga', 'cf']
    if extracted.suffix in suspicious_tlds:
        score += 50
        reasons.append("Suspicious top-level domain")
 
    try:
        socket.gethostbyname(domain)
    except:
        score += 30
        reasons.append("Domain does not resolve")
 
    try:
        domain_info = whois.whois(domain)
        creation_date = domain_info.creation_date
 
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
 
        from dateutil import parser
        if isinstance(creation_date, str):
            creation_date = parser.parse(creation_date)
 
        if creation_date:
            age_days = (datetime.now(creation_date.tzinfo) - creation_date).days
            years = age_days // 365
            months = (age_days % 365) // 30
 
            if years >= 10:
                maturity = "Very Established Domain"
            elif years >= 3:
                maturity = "Established Domain"
            elif years >= 1:
                maturity = "Moderately New Domain"
            else:
                maturity = "Very New Domain"
                score += 20
 
            reasons.append(f"Domain age: {years} years {months} months")
            reasons.append(f"Domain reputation: {maturity}")
 
    except Exception:
        reasons.append("WHOIS lookup failed")
 
    keywords = ['login', 'verify', 'update', 'secure', 'account', 'bank', 'password']
    if any(word in url.lower() for word in keywords):
        score += 25
        reasons.append("Contains phishing keywords")
 
    if score >= 100:
        risk = "High Risk"
    elif score >= 50:
        risk = "Medium Risk"
    else:
        risk = "Low Risk"
 
    confidence = min(int((score / 150) * 100), 100)
 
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
    db_path = os.path.join(app.instance_path, 'database.db')
 
    if not os.path.exists(db_path):
        print("Database not found. Creating new database...")
        db.create_all()
        create_demo_users()
        print("Database created successfully.")
    else:
        print("Database already exists.")
 
 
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
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')
 
        if password != confirm_password:
            flash("Passwords do not match", "danger")
            return redirect(url_for('register'))
 
        if User.query.filter_by(username=username).first():
            flash("Username already exists", "danger")
            return redirect(url_for('register'))
 
        hashed_password = generate_password_hash(password)
 
        new_user = User(
            username=username,
            email=email,
            password=hashed_password
        )
 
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
        username = request.form['username']
        password = request.form['password']

        # ✅ Read next BEFORE checking anything
        next_page = request.form.get('next') or request.args.get('next')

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
 
    page = request.args.get('page', 1, type=int)
 
    pagination = Scan.query.filter_by(user_id=current_user.id)\
        .order_by(Scan.id.desc())\
        .paginate(page=page, per_page=10)
 
    history = pagination.items
 
    total_scans = Scan.query.filter_by(user_id=current_user.id).count()
 
    today_date = datetime.now().strftime("%d-%m-%Y")
    check_count_today = Scan.query.filter(
        Scan.user_id == current_user.id,
        Scan.time.like(f"{today_date}%")
    ).count()
 
    current_time = datetime.now().strftime("%I:%M %p")
 
    return render_template(
        'dashboard.html',
        history=history,
        pagination=pagination,
        total_scans=total_scans,
        check_count_today=check_count_today,
        current_time=current_time
    )
 
 
@app.route('/submit', methods=['POST'])
@login_required
def submit():
    url = request.form.get('url')
 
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
        time=datetime.now().strftime("%d-%m-%Y %I:%M %p")
    )
 
    db.session.add(new_scan)
    db.session.commit()
 
    confidence = min(int((score / 150) * 100), 100)
 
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
        url = request.form.get('url')
 
        new_report = Scan(
            user_id=current_user.id,
            url=url,
            risk="High Risk",
            score=90,
            time=datetime.now().strftime("%d-%m-%Y %I:%M %p")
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
 
    reports = Scan.query.filter_by(risk="High Risk")\
        .order_by(Scan.id.desc()).all()
 
    return render_template('admin_reported.html', reports=reports)
 
 
@app.route('/contact', methods=['GET', 'POST'])
def contact():
    if request.method == 'POST':
        name = request.form.get('name')
        email = request.form.get('email')
        message = request.form.get('message')
 
        new_message = ContactMessage(
            name=name,
            email=email,
            message=message,
            time=datetime.now().strftime("%d-%m-%Y %I:%M %p")
        )
 
        db.session.add(new_message)
        db.session.commit()
 
        flash("Message sent successfully!", "success")
        return redirect(url_for('contact'))
 
    return render_template('contact.html')
 
 
@app.route('/delete_scan/<int:scan_id>')
@login_required
def delete_scan(scan_id):
 
    if current_user.role != "admin":
        return redirect(url_for('dashboard'))
 
    scan = Scan.query.get_or_404(scan_id)
    db.session.delete(scan)
    db.session.commit()
 
    flash("Scan deleted successfully.", "success")
    return redirect(url_for('database'))
 
 
@app.route('/delete_message/<int:msg_id>')
@login_required
def delete_message(msg_id):
    if current_user.role != "admin":
        return redirect(url_for('dashboard'))
 
    message = ContactMessage.query.get_or_404(msg_id)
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
