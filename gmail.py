"""Read-only Gmail access: sign in with Google, list messages, fetch one.

Only the gmail.readonly permission is requested. The access token lives in the
server's memory for at most an hour; no token or email is written to disk.
"""
import base64
import hashlib
import os
import re
import secrets
import time
from urllib.parse import urlencode

import requests

AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth'
TOKEN_URL = 'https://oauth2.googleapis.com/token'
REVOKE_URL = 'https://oauth2.googleapis.com/revoke'
API = 'https://gmail.googleapis.com/gmail/v1/users/me/messages'
SCOPE = 'https://www.googleapis.com/auth/gmail.readonly'
FOLDERS = {'inbox': 'INBOX', 'spam': 'SPAM'}
MAX_BYTES = 5 * 1024 * 1024

_tokens: dict = {}          # user id -> (access token, expiry time)


class GmailError(Exception):
    """A message that is safe to show to the user."""


def configured():
    return bool(os.environ.get('GOOGLE_CLIENT_ID') and os.environ.get('GOOGLE_CLIENT_SECRET'))


def start_sign_in(redirect_uri):
    """Return (url to send the browser to, state, verifier)."""
    state, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
    query = urlencode({'client_id': os.environ['GOOGLE_CLIENT_ID'], 'redirect_uri': redirect_uri,
                       'response_type': 'code', 'scope': SCOPE, 'state': state,
                       'code_challenge': challenge, 'code_challenge_method': 'S256',
                       'prompt': 'select_account consent'})
    return f'{AUTH_URL}?{query}', state, verifier


def finish_sign_in(user_id, code, verifier, redirect_uri):
    data = _call(requests.post, TOKEN_URL, data={
        'code': code, 'code_verifier': verifier, 'redirect_uri': redirect_uri,
        'client_id': os.environ['GOOGLE_CLIENT_ID'],
        'client_secret': os.environ['GOOGLE_CLIENT_SECRET'], 'grant_type': 'authorization_code'})
    if 'access_token' not in data:
        raise GmailError("Google did not give access. Please try again.")
    if SCOPE not in data.get('scope', SCOPE):
        raise GmailError("Permission to read mail was not ticked, so nothing can be listed.")
    _tokens[user_id] = (data['access_token'], time.time() + int(data.get('expires_in', 3600)) - 30)


def connected(user_id):
    token, expiry = _tokens.get(user_id, (None, 0))
    if time.time() >= expiry:
        _tokens.pop(user_id, None)
        return None
    return token


def disconnect(user_id):
    token, _ = _tokens.pop(user_id, (None, 0))
    if token:
        try:
            requests.post(REVOKE_URL, data={'token': token}, timeout=8)
        except requests.RequestException:
            pass


def _call(method, url, **kwargs):
    try:
        response = method(url, timeout=10, **kwargs)
        response.raise_for_status()
        return response.json()
    except (requests.RequestException, ValueError):
        raise GmailError("Gmail did not respond as expected. Try connecting again.")


def _get(token, path='', **params):
    return _call(requests.get, API + path, params=params,
                 headers={'Authorization': f'Bearer {token}'})


def list_messages(token, folder='inbox', limit=15):
    messages = []
    listing = _get(token, labelIds=FOLDERS.get(folder, 'INBOX'), maxResults=limit)
    for item in listing.get('messages', []):
        meta = _get(token, f"/{item['id']}", format='metadata',
                    metadataHeaders=['From', 'Subject', 'Date'])
        headers = {h['name'].lower(): h['value'] for h in meta.get('payload', {}).get('headers', [])}
        messages.append({'id': item['id'], 'sender': headers.get('from', ''),
                         'subject': headers.get('subject') or '(no subject)',
                         'date': headers.get('date', '')})
    return messages


def fetch_raw(token, message_id):
    """The whole message, as a downloaded .eml file would be."""
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', message_id):
        raise GmailError("That is not a valid message.")
    data = _get(token, f'/{message_id}', format='raw')
    raw = data.get('raw', '')
    if not raw or len(raw) * 3 // 4 > MAX_BYTES:
        raise GmailError("That email is empty or larger than 5 MB.")
    return base64.urlsafe_b64decode(raw + '=' * (-len(raw) % 4))
