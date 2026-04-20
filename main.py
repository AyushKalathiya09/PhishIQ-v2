# main.py — Production entry point for Gunicorn on Render
# Gunicorn imports this file and looks for the 'app' object.
# Database must be initialized HERE (not inside __main__) because
# Gunicorn never runs __main__ blocks.

from app import app, initialize_database

# Initialize DB when the module loads (works under Gunicorn too)
with app.app_context():
    initialize_database()
