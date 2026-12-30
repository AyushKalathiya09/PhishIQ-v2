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

**Accounts:** there are no built-in passwords. Set `ADMIN_PASSWORD` (and optionally `DEMO_PASSWORD`) as environment variables.

---

## Key Features

**Machine Learning Detection**
- Gradient boosting model on 20 features read from the URL text
- Training and live scanning share the same feature code (`features.py`)
- Rules on top for look-alike brand names, IP addresses, punycode and very new domains

**Detection Pipeline**
- Blacklists and threat intelligence first, then the model and rules
- Well known sites are recognised to reduce false alarms

**Real-Time API Integration**
- Google Safe Browsing — checks URLs against Google's continuously updated threat database
- VirusTotal — aggregates results from 70+ antivirus and threat intelligence engines
- URLScan.io — performs reputation analysis and behavioral scanning
- OpenPhish Community Feed — checks against a live, community-sourced phishing feed

**Local Blacklist (optional)**
- Loads `malicious_phish.csv` and PhishTank's `verified_online.csv` if you place them in the project folder
- These files are too large for GitHub and are not included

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
- Rate limiting on login, registration, scan, report and contact forms
- Open redirect prevention on login flow
- No raw passwords stored — all hashed with Werkzeug's PBKDF2-SHA256

---

## Detection Pipeline

| Step | Method |
|------|--------|
| 1 | Local blacklist |
| 2 | OpenPhish community feed |
| 3 | Google Safe Browsing, URLScan.io, VirusTotal (in parallel) |
| 4 | Well known website check |
| 5 | Machine learning model plus rules |

---

## Email Fraud Scanner

Paste an email or message, or upload a `.eml` or `.pdf` file. A PDF usually has no email headers, so the sender checks work best with `.eml`. It is analysed and not saved.

It combines rules with a language model (`email_model.pkl`, TF-IDF and logistic regression). The model adds points only when it is very confident.

| Model test (threshold 0.9) | Bad mail caught | False alarms |
|------|------|------|
| Held out mail from the training sources | 93% | 0.2% |
| SpamAssasin, a source it was not trained on | 78% | 0.7% |

The first row is optimistic, because the model learns the habits of each source. The second is closer to real use, though it is older mail, and settings were chosen with its score in view, so expect less on today's scams. "Bad mail" includes ordinary spam as well as phishing. Retrain with `python train_email.py data` using the "Phishing Email Curated Datasets" (Champa et al., zenodo.org/records/8339691, CC BY 4.0).

It checks the sender (fake display name, different reply domain, failed SPF/DKIM/DMARC), the wording (urgency, threats, password or OTP requests, prizes, payments), links (including text that hides a different destination) and risky attachments. It can miss well written fraud and can flag genuine mail.

---

## More Features

- **Report review:** a reported link changes results only after the admin approves it.
- **Safe sites:** the admin can list hosts that rules and the model should not flag.
- **QR scanner:** checks the link in a QR picture, and shows who a UPI code pays.
- **PDF report:** download any scan result.
- **Awareness quiz** at `/quiz`: ten made-up messages, "phishing or safe?".
- **Admin charts:** scans per day, risk levels and the most common high risk domains.
- **Try it on the home page:** check a link with no account; nothing is saved.
- **Link breakdown:** shows which part of a link is the real website.
- **Already clicked?** checklist at `/help`.
- **Hindi, Gujarati and Hinglish** scam phrases in the email rules.
- **Gmail scanning:** list the inbox or spam folder and scan a message (needs the setup below).
- **Accounts:** change password, reset link (by email or from the admin), delete your history.
- **Privacy page** at `/privacy`.

### Browser extension

1. In Chrome, open `chrome://extensions` and turn on Developer mode.
2. Choose **Load unpacked** and select the `extension` folder.
3. On your PhishIQ **Account** page, copy the site address and token into the extension settings.

---

## How Well Does It Detect?

Whole scanner (model and rules, with blacklists and APIs switched off), measured on 30 December 2026. The Medium Risk line (a score of 50) was chosen with the safe lists below in view, so expect slightly more false alarms in real use:

| Test | Flagged as Medium or High |
|------|---------------------------|
| Phishing links from the OpenPhish feed, held out half (150) | 76% |
| Popular website homepages, Tranco top 100k (5,000) | 1.8% false alarms |
| Ordinary inner pages from unseen domains (5,000) | 4.3% false alarms |

The model alone is weak (29% recall, ROC-AUC 0.76 on unseen domains). Much of today's detection comes from rules, such as the one for free hosting platforms, so every page on those platforms is at least Medium Risk. The feed is a small sample from one day. "Low Risk" is not proof that a link is safe.

```bash
python train.py path/to/malicious_phish.csv
python evaluate.py data/openphish.txt data/tranco.zip path/to/malicious_phish.csv
```

---

## Gmail Scanning Setup (optional)

1. In [Google Cloud Console](https://console.cloud.google.com/), create a project and enable the **Gmail API**.
2. Set up the OAuth consent screen as **External**, keep it in **Testing**, and add your Gmail address as a test user.
3. Add the scope `https://www.googleapis.com/auth/gmail.readonly`.
4. Create an **OAuth client ID** of type **Web application**. Add the redirect address `http://127.0.0.1:5000/gmail/callback` (and `https://your-site/gmail/callback` when deployed, with `SITE_URL` set).
5. Put `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in your `.env` file and restart.

Testing mode works only for the test users you add. Opening it to everyone needs Google's verification, because reading mail is a restricted permission. The access key is held in memory, so keep one Gunicorn worker.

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
├── ml_model.py             Scanning pipeline and API integrations
├── features.py             URL features and brand rules
├── email_scanner.py        Email and message fraud checks
├── pdf_reader.py           Reads emails saved as PDF
├── page_check.py           Safe check for fake login forms
├── brand.py                Draws the logo images (Windows fonts)
├── gmail.py                Read-only Gmail connection
├── quiz.py                 Questions for the awareness quiz
├── train_email.py          Email model training
├── evaluate.py             Detection and false alarm measurement
├── static/                 Stylesheet, script, icon and share image
├── train.py                Model training
├── tests/                  Automated tests
├── main.py                 Production entry point used by Gunicorn
├── Procfile                Render deployment configuration
├── gunicorn.conf.py        Gunicorn worker and timeout settings
├── requirements.txt        All Python package dependencies with pinned versions
├── .env.example            Environment variable template for local setup
├── .gitignore              Files and directories excluded from version control
├── model.pkl               Serialized trained ML model
├── malicious_phish.csv     Training data and blacklist (not in GitHub)
└── templates/              Pages, all built on base.html
```

---

## Local Setup Guide

Follow the steps below to run PhishIQ on your local machine.

### Step 1 — Clone the Repository

```bash
git clone https://github.com/AyushKalathiya09/PhishIQ-v2.git
cd PhishIQ-v2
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
ADMIN_PASSWORD=at_least_8_characters
GOOGLE_API_KEY=your_google_safe_browsing_api_key
VIRUSTOTAL_API_KEY=your_virustotal_api_key
URLSCAN_API_KEY=your_urlscan_io_api_key
```

### Step 5 - Run the Tests (Optional)

```bash
pip install pytest
python -m pytest
```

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
- `ADMIN_PASSWORD`
- `SITE_URL` (your own domain, used in the sitemap and share links)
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

## Author

**Ayush Kalathiya**
- GitHub: [AyushKalathiya09](https://github.com/AyushKalathiya09)

---

## License

This project is developed for educational purposes as a college final-year project. It is provided as-is and is free to use, modify, and distribute for non-commercial purposes.

---

PhishIQ — 2026 | Built with Python and Flask
