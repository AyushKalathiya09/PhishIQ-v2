# 🛡️ PhishIQ — AI-Powered Phishing URL Detection System

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10+-blue?style=for-the-badge&logo=python" />
  <img src="https://img.shields.io/badge/Flask-3.1-black?style=for-the-badge&logo=flask" />
  <img src="https://img.shields.io/badge/Machine%20Learning-Scikit--Learn-orange?style=for-the-badge&logo=scikitlearn" />
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" />
</p>

> **PhishIQ** is a web-based phishing URL detection application that uses a multi-layer detection pipeline combining Machine Learning and real-time threat intelligence APIs to identify malicious URLs with high accuracy.

---

## 🚀 Live Demo

🔗 **[https://phishiq.onrender.com](https://phishiq.onrender.com)**

**Demo Credentials:**
| Role | Username | Password |
|------|----------|----------|
| Admin | `admin` | `admin123` |
| User | `demo` | `demo123` |

---

## 🎯 Features

- 🤖 **Machine Learning Model** — Gradient Boosting Classifier trained on 11,700+ real URLs
- 🔍 **Multi-Layer Detection Pipeline** — 6 detection layers from brand spoof to ML fallback
- 🌐 **Real-Time API Integration** — Google Safe Browsing, VirusTotal, URLScan.io, OpenPhish
- 📋 **Local Blacklist** — 700,000+ known malicious URLs (malicious_phish + PhishTank)
- 👤 **User Authentication** — Register, Login, Role-based access (Admin/User)
- 📊 **Admin Dashboard** — View all scans, user reports, and contact messages
- 🗂️ **Scan History** — Full database of all past URL checks
- 📌 **URL Reporting** — Users can manually report suspicious URLs
- 🔒 **Security** — CSRF protection, password hashing, open redirect prevention

---

## 🧠 Detection Pipeline

| Layer | Method | Speed |
|-------|--------|-------|
| 1.5 | Brand name in subdomain (rule-based) | ⚡ Instant |
| 2.0 | Google Safe Browsing API | 🌐 ~200ms |
| 2.3 | Local Blacklist (700K+ URLs) | ⚡ Instant |
| 2.5 | OpenPhish Community Feed | ⚡ Cached |
| 2.7 | URLScan.io API | 🌐 ~300ms |
| 2.9 | VirusTotal API (3+ engines) | 🌐 ~300ms |
| 3.0 | ML Model (fallback, unknown URLs) | ⚡ ~50ms |

---

## 🧪 ML Model Performance

| Metric | Score |
|--------|-------|
| Accuracy | ~97% |
| Precision | ~97% |
| Recall | ~97% |
| F1 Score | ~97% |
| ROC-AUC | ~99% |

> Model: `GradientBoostingClassifier` — 200 estimators, max_depth=5, trained with 5-Fold Cross-Validation

---

## 🏗️ Tech Stack

| Layer | Technology |
|-------|-----------|
| Backend | Python, Flask |
| Machine Learning | Scikit-Learn, NumPy, Pandas |
| Database | SQLite (via Flask-SQLAlchemy) |
| Authentication | Flask-Login, Werkzeug |
| Security | Flask-WTF (CSRF), Password Hashing |
| APIs | Google Safe Browsing, VirusTotal, URLScan.io, OpenPhish |
| Deployment | Gunicorn, Render |

---

## ⚙️ Local Setup

### 1. Clone the repository
```bash
git clone https://github.com/AyushKalathiya09/PhishIQ.git
cd PhishIQ
```

### 2. Create virtual environment
```bash
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # Mac/Linux
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

### 4. Set up environment variables
```bash
# Copy the example file
cp .env.example .env

# Edit .env and add your API keys
```

Your `.env` file should look like:
```
GOOGLE_API_KEY=your_key_here
URLSCAN_API_KEY=your_key_here
VIRUSTOTAL_API_KEY=your_key_here
SECRET_KEY=any_random_secret_string
```

### 5. Download Training Dataset *(for retraining only)*
Download from [Kaggle — Web Page Phishing Detection Dataset](https://www.kaggle.com/datasets/shashwatwork/web-page-phishing-detection-dataset) and place `dataset_phishing.csv` in the project folder.

### 6. Run the app
```bash
python app.py
```
Visit: `http://127.0.0.1:5000`

> **Note:** The ML model (`model.pkl`) will be trained automatically on first run if not present.

---

## 📁 Project Structure

```
PhishIQ/
├── app.py               # Main Flask application & routes
├── ml_model.py          # ML model, feature extraction, API checks
├── main.py              # Production entry point (Gunicorn)
├── Procfile             # Deployment config for Render
├── gunicorn.conf.py     # Gunicorn server settings
├── requirements.txt     # Python dependencies
├── .env.example         # Environment variables template
├── .gitignore           # Files excluded from Git
├── migrate_db.py        # Database migration utility
├── templates/           # HTML templates (Jinja2)
│   ├── home.html
│   ├── dashboard.html
│   ├── result.html
│   ├── admin.html
│   └── ...
└── static/              # CSS, JS, images
```

---

## 🌐 API Keys Required

| API | Purpose | Free Tier |
|-----|---------|-----------|
| [Google Safe Browsing](https://developers.google.com/safe-browsing) | Check URLs against Google's threat database | ✅ Free |
| [VirusTotal](https://www.virustotal.com/gui/my-apikey) | Multi-engine malware scanning | ✅ Free (4 req/min) |
| [URLScan.io](https://urlscan.io/user/profile/) | URL reputation scanning | ✅ Free |

---

## 👨‍💻 Authors

**Ayush Kalathiya**
- GitHub: [@AyushKalathiya09](https://github.com/AyushKalathiya09)

**Devam Pandya**
- GitHub: [@devampandya10-dev](https://github.com/devampandya10-dev)

---


## 📄 License

This project is built for educational purposes as a college project.

---

<p align="center">Made with ❤️ for college project | PhishIQ 2026</p>
