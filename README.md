# PhishIQ — AI-Powered Phishing URL Detection System

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10+-blue?style=for-the-badge&logo=python" />
  <img src="https://img.shields.io/badge/Flask-3.1-black?style=for-the-badge&logo=flask" />
  <img src="https://img.shields.io/badge/Machine%20Learning-Scikit--Learn-orange?style=for-the-badge&logo=scikitlearn" />
  <img src="https://img.shields.io/badge/Deployment-Render-purple?style=for-the-badge&logo=render" />
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" />
</p>

PhishIQ is a full-stack, web-based phishing URL detection application built with Flask and Python. It uses a multi-layer detection pipeline that combines a trained Machine Learning model with real-time threat intelligence APIs to identify malicious and phishing URLs with high accuracy. The system is designed for both end users and administrators, featuring role-based access control, scan history tracking, and a user reporting mechanism.

This project was developed as a college final-year project, with an emphasis on real-world applicability, clean architecture, and production-grade deployment.

---

## Live Demo

**URL:** [https://phishiq.onrender.com](https://phishiq.onrender.com)

**Demo Credentials:**

| Role  | Username | Password |
|-------|----------|----------|
| Admin | admin    | admin123 |
| User  | demo     | demo123  |

---

## Key Features

**Machine Learning Detection**
- Gradient Boosting Classifier trained on over 11,700 labelled URLs
- Extracts 20+ structural and lexical features from each URL
- Achieves approximately 97% accuracy with ~99% ROC-AUC score
- Model is serialized as `model.pkl` using Joblib and loaded at startup

**Multi-Layer Detection Pipeline**
- Six sequential detection layers, from fast rule-based checks to API lookups to ML fallback
- Short-circuits as soon as a definitive verdict is reached, minimizing latency
- API results are cached to reduce redundant external calls

**Real-Time API Integration**
- Google Safe Browsing — checks URLs against Google's continuously updated threat database
- VirusTotal — aggregates results from 70+ antivirus and threat intelligence engines
- URLScan.io — performs reputation analysis and behavioral scanning
- OpenPhish Community Feed — checks against a live, community-sourced phishing feed

**Local Blacklist**
- Bundled with over 700,000 known malicious URLs sourced from the `malicious_phish.csv` and PhishTank datasets
- Lookups are performed in-memory using a Python set for near-instant response

**User Authentication and Role-Based Access**
- Secure registration and login with password hashing via Werkzeug
- Two roles: Admin and standard User
- Admins can view all scans, user reports, and contact form submissions across all accounts
- Users can view only their own scan history

**User Reporting**
- Authenticated users can manually flag URLs they consider suspicious
- Reported URLs are stored and surfaced in the admin dashboard for review

**Admin Dashboard**
- Overview of all URL scans with timestamps, verdicts, and detection method
- Full table of user-submitted reports with associated usernames and notes
- Contact message inbox for user-submitted feedback

**Security**
- CSRF protection on all forms via Flask-WTF
- Rate limiting via Flask-Limiter to prevent abuse
- Open redirect prevention on login flow
- No raw passwords stored — all hashed with Werkzeug's PBKDF2-SHA256

---

## Detection Pipeline — Layer Breakdown

The pipeline processes each URL through the following layers in sequence. Each layer can either return a definitive verdict (safe or phishing) or pass the URL to the next layer.

| Layer | Method                                      | Typical Speed |
|-------|---------------------------------------------|---------------|
| 1.5   | Brand name spoofing in subdomain (rule-based) | Instant       |
| 2.0   | Google Safe Browsing API                    | ~200 ms       |
| 2.3   | Local Blacklist (700,000+ known URLs)        | Instant       |
| 2.5   | OpenPhish Community Feed (cached)           | Instant       |
| 2.7   | URLScan.io API                              | ~300 ms       |
| 2.9   | VirusTotal API (flags if 3+ engines detect) | ~300 ms       |
| 3.0   | ML Model — Gradient Boosting fallback       | ~50 ms        |

If no prior layer produces a verdict, the Machine Learning model is used as the final decision-maker.

---

## Machine Learning Model — Performance

The model was trained using 5-Fold Stratified Cross-Validation on the Kaggle Web Page Phishing Detection Dataset.

| Metric    | Score   |
|-----------|---------|
| Accuracy  | ~97%    |
| Precision | ~97%    |
| Recall    | ~97%    |
| F1 Score  | ~97%    |
| ROC-AUC   | ~99%    |

**Model configuration:** `GradientBoostingClassifier` — 200 estimators, max_depth=5, learning_rate=0.1

**Features used for classification (20+ total):**
- URL length, hostname length, path length, query string length
- Number of dots, hyphens, underscores, slashes, digits, special characters
- Presence of IP address in hostname
- Count of subdomains
- Presence of HTTPS
- Use of URL shortening services
- Presence of suspicious keywords (login, secure, verify, update, account, etc.)
- Top-level domain risk score
- Entropy of the URL string

---

## Technology Stack

| Layer              | Technology                                           |
|--------------------|------------------------------------------------------|
| Backend Framework  | Python 3.10+, Flask 3.1                              |
| Machine Learning   | Scikit-Learn 1.8, NumPy 2.4, Pandas 3.0             |
| Database           | SQLite via Flask-SQLAlchemy 3.1 / SQLAlchemy 2.0     |
| Authentication     | Flask-Login 0.6, Werkzeug 3.1                        |
| Security           | Flask-WTF 1.2 (CSRF), Flask-Limiter 4.1             |
| HTTP Client        | Requests 2.33                                        |
| URL Parsing        | tldextract 5.3, dnspython 2.8                        |
| Templating         | Jinja2 3.1                                           |
| Production Server  | Gunicorn 23.0                                        |
| Cloud Deployment   | Render                                               |
| Environment Config | python-dotenv 1.2                                    |

---

## Project Structure

```
PhishIQ/
├── app.py                  Main Flask application, all routes and view logic
├── ml_model.py             ML model training, feature extraction, API integrations
├── main.py                 Production entry point used by Gunicorn
├── migrate_db.py           Database schema migration utility
├── Procfile                Render deployment configuration
├── gunicorn.conf.py        Gunicorn worker and timeout settings
├── requirements.txt        All Python package dependencies with pinned versions
├── .env.example            Environment variable template for local setup
├── .gitignore              Files and directories excluded from version control
├── model.pkl               Serialized trained ML model (auto-generated on first run)
├── dataset_phishing.csv    Training dataset (Kaggle Web Page Phishing Detection)
├── malicious_phish.csv     Local blacklist dataset (700,000+ malicious URLs)
├── templates/              Jinja2 HTML templates
│   ├── home.html           Landing page and URL scan form
│   ├── dashboard.html      User scan history
│   ├── result.html         Detailed scan result page
│   ├── admin.html          Admin overview panel
│   ├── admin_reported.html Admin view for reported URLs
│   ├── login.html
│   ├── register.html
│   └── contact.html
└── static/                 CSS stylesheets, JavaScript, and static assets
```

---

## Local Setup Guide

Follow the steps below to run PhishIQ on your local machine.

### Step 1 — Clone the Repository

```bash
git clone https://github.com/AyushKalathiya09/PhishIQ.git
cd PhishIQ
```

### Step 2 — Create a Virtual Environment

```bash
python -m venv venv

# Activate on Windows
venv\Scripts\activate

# Activate on macOS / Linux
source venv/bin/activate
```

### Step 3 — Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 4 — Configure Environment Variables

Copy the example file and fill in your API keys:

```bash
cp .env.example .env
```

Edit `.env` and provide the following values:

```
SECRET_KEY=any_long_random_string_here
GOOGLE_API_KEY=your_google_safe_browsing_api_key
VIRUSTOTAL_API_KEY=your_virustotal_api_key
URLSCAN_API_KEY=your_urlscan_io_api_key
```

### Step 5 — Download the Training Dataset (Optional — Only if Retraining the Model)

Download the dataset from Kaggle:
[Web Page Phishing Detection Dataset](https://www.kaggle.com/datasets/shashwatwork/web-page-phishing-detection-dataset)

Place `dataset_phishing.csv` in the root project directory. The model (`model.pkl`) will be automatically trained and saved on the first application run if it is not already present.

### Step 6 — Run the Application

```bash
python app.py
```

Open your browser and navigate to: `http://127.0.0.1:5000`

---

## API Keys — Where to Obtain Them

All three external APIs offer free tiers sufficient for development and personal use.

| API Service         | Registration URL                                                    | Free Tier Limits        |
|---------------------|---------------------------------------------------------------------|-------------------------|
| Google Safe Browsing | [developers.google.com/safe-browsing](https://developers.google.com/safe-browsing) | Free, requires GCP project |
| VirusTotal          | [virustotal.com/gui/my-apikey](https://www.virustotal.com/gui/my-apikey) | 4 requests per minute   |
| URLScan.io          | [urlscan.io/user/profile](https://urlscan.io/user/profile/)         | Free public plan        |

Note: The application will still function without API keys, but the pipeline will skip those layers and rely more heavily on the local blacklist and ML model.

---

## Deployment — Render

PhishIQ is configured for one-click deployment on Render using the included `Procfile` and `gunicorn.conf.py`.

The `Procfile` instructs Render to start the application with:
```
web: gunicorn main:app
```

Gunicorn is configured with appropriate worker count and timeout settings in `gunicorn.conf.py` to handle the startup time required for loading the ML model and blacklist into memory.

Set the following environment variables in the Render dashboard under **Environment**:
- `SECRET_KEY`
- `GOOGLE_API_KEY`
- `VIRUSTOTAL_API_KEY`
- `URLSCAN_API_KEY`

---

## Database Schema Overview

PhishIQ uses SQLite with Flask-SQLAlchemy. The following tables are defined:

- **User** — Stores registered user accounts with hashed passwords and role flags
- **ScanResult** — Records every URL scan with the URL, verdict, detection method, confidence score, and timestamp
- **Report** — Stores user-submitted reports of suspicious URLs linked to the reporting user
- **ContactMessage** — Stores messages submitted through the contact form

On first run, all tables are created automatically via `db.create_all()`.

---

## Authors

**Ayush Kalathiya**
- GitHub: [AyushKalathiya09](https://github.com/AyushKalathiya09)

**Devam Pandya**
- GitHub: [devampandya10-dev](https://github.com/devampandya10-dev)

---

## License

This project is developed for educational purposes as a college final-year project. It is provided as-is and is free to use, modify, and distribute for non-commercial purposes.

---

PhishIQ — 2026 | Built with Python and Flask
