import asyncio
import base64
import logging
import os
import threading
import time

from analyzer.parser import parse_eml_bytes
from analyzer.scoring import analyze
from integrations import gmail_auth, store

log = logging.getLogger("gmail")

POLL_SECONDS = int(os.environ.get("GMAIL_POLL_SECONDS", "120"))
MAX_PER_LABEL = int(os.environ.get("GMAIL_MAX_PER_SYNC", "25"))
LABELS = [x.strip().upper() for x in os.environ.get("GMAIL_LABELS", "INBOX").split(",") if x.strip()]

_lock = threading.Lock()


def _decode(raw_b64):
    return base64.urlsafe_b64decode(raw_b64 + "=" * (-len(raw_b64) % 4))


def _list_ids(service, label):
    resp = service.users().messages().list(
        userId="me", labelIds=[label], maxResults=MAX_PER_LABEL,
        includeSpamTrash=(label == "SPAM"),
    ).execute()
    return [m["id"] for m in resp.get("messages", [])]


def _analyse_message(service, message_id):
    msg = service.users().messages().get(userId="me", id=message_id, format="raw").execute()
    labels = msg.get("labelIds", [])
    received = int(msg.get("internalDate", "0"))
    thread = msg.get("threadId", "")
    try:
        raw = _decode(msg["raw"])
        report = analyze(parse_eml_bytes(raw))          # the existing engine, unchanged
        store.save_result(message_id, thread, received,
                          str(report["from"] or ""), str(report["subject"] or ""),
                          labels, report["verdict"], report["total"], report=report)
        return True
    except Exception:
        log.exception("Could not analyse message %s", message_id)
        store.save_result(message_id, thread, received, "", "", labels, "Error", 0,
                          error="This message could not be analysed.")
        return False


def sync_once():
    """Fetch new mail, analyse it, store the verdicts."""
    if not _lock.acquire(blocking=False):
        return {"status": "busy"}
    try:
        creds = gmail_auth.load_credentials()
        if creds is None:
            return {"status": "not_connected"}
        service = gmail_auth.gmail_service(creds)
        if not store.get_meta("account_email"):
            store.set_meta("account_email", gmail_auth.account_email(service))

        analysed = failed = 0
        for label in LABELS:
            ids = _list_ids(service, label)
            known = store.known_ids(ids)
            for mid in reversed([i for i in ids if i not in known]):   # oldest first
                if _analyse_message(service, mid):
                    analysed += 1
                else:
                    failed += 1
        store.set_meta("last_sync_at", str(int(time.time())))
        store.set_meta("last_error", "")
        return {"status": "ok", "new": analysed, "errors": failed}
    except Exception as exc:
        log.exception("Gmail sync failed")
        store.set_meta("last_error",
                       f"Last sync failed ({type(exc).__name__}). It will retry automatically.")
        return {"status": "failed"}
    finally:
        _lock.release()


def disconnect_and_wipe():
    """Revoke access, delete the token, and erase all stored results."""
    with _lock:   # waits for a running sync so it cannot re-insert rows
        gmail_auth.disconnect()
        store.wipe_all()


async def sync_loop():
    await asyncio.sleep(3)
    while True:
        if gmail_auth.is_connected():
            await asyncio.to_thread(sync_once)
        await asyncio.sleep(POLL_SECONDS)
