# PhishIQ — Gunicorn production server config
# Used when deploying on Render / Railway / VPS

workers = 1          # Keep 1 worker (ML model loading is heavy)
bind = "0.0.0.0:8080"
timeout = 120        # Allow time for ML model + blacklist loading on cold start
