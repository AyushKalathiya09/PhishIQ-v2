# PhishIQ — Gunicorn production server config
# Used when deploying on Render / Railway / VPS

import os

workers = 1          # Keep 1 worker (ML model loading is heavy)
bind = "0.0.0.0:" + os.environ.get("PORT", "8080")   # hosts such as Render set PORT
timeout = 120        # Allow time for ML model + blacklist loading on cold start
