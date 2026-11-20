import json
import os
from pathlib import Path

import requests
from google.auth.exceptions import RefreshError
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build

from integrations import store

ROOT = Path(__file__).resolve().parent.parent
CRED_DIR = ROOT / "credentials"
CLIENT_SECRET = Path(os.environ.get("GMAIL_CLIENT_SECRET", CRED_DIR / "client_secret.json"))
TOKEN_PATH = CRED_DIR / "gmail_token.json"
SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]   # read-only, nothing more
REDIRECT_URI = os.environ.get("GMAIL_REDIRECT_URI", "http://127.0.0.1:8000/gmail/callback")


def is_configured():
    return CLIENT_SECRET.exists()


def is_connected():
    return TOKEN_PATH.exists()


def _new_flow():
    return Flow.from_client_secrets_file(
        str(CLIENT_SECRET), scopes=SCOPES, redirect_uri=REDIRECT_URI
    )


def start_authorization():
    """Return (google_url, state, pkce_code_verifier)."""
    flow = _new_flow()
    url, state = flow.authorization_url(access_type="offline", prompt="consent")
    return url, state, flow.code_verifier


def finish_authorization(code, code_verifier):
    flow = _new_flow()
    flow.code_verifier = code_verifier
    flow.fetch_token(code=code)
    creds = flow.credentials
    if not creds.refresh_token:
        raise RuntimeError("Google did not return a refresh token")
    _save(creds)
    return creds


def _save(creds):
    CRED_DIR.mkdir(parents=True, exist_ok=True)
    fd = os.open(TOKEN_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(creds.to_json())
    os.chmod(TOKEN_PATH, 0o600)


def load_credentials():
    """Return valid credentials, refreshing if needed. None if not connected."""
    if not TOKEN_PATH.exists():
        return None
    creds = Credentials.from_authorized_user_file(str(TOKEN_PATH), SCOPES)
    if creds.valid:
        return creds
    if not creds.refresh_token:
        return None
    try:
        creds.refresh(Request())
    except RefreshError:
        TOKEN_PATH.unlink(missing_ok=True)
        store.set_meta("last_error",
                       "Google rejected the saved login (it expired or was revoked). "
                       "Connect Gmail again.")
        return None
    _save(creds)
    return creds


def gmail_service(creds):
    # A new service object per use: the client library is not thread-safe.
    return build("gmail", "v1", credentials=creds, cache_discovery=False)


def account_email(service):
    return service.users().getProfile(userId="me").execute()["emailAddress"]


def disconnect():
    """Revoke access with Google (best effort) and delete the local token."""
    if TOKEN_PATH.exists():
        try:
            data = json.loads(TOKEN_PATH.read_text())
            token = data.get("refresh_token") or data.get("token")
            if token:
                requests.post("https://oauth2.googleapis.com/revoke",
                              params={"token": token}, timeout=10)
        except Exception:
            pass
        TOKEN_PATH.unlink(missing_ok=True)
    store.set_meta("account_email", "")
    store.set_meta("last_error", "")
