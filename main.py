# main.py — Production entry point for PhishIQ
# Used by deployment platforms (Render, Railway, etc.)
# This file simply imports and runs the Flask app from app.py

from app import app, initialize_database

if __name__ == '__main__':
    with app.app_context():
        initialize_database()
    app.run()
