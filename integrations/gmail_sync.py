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
MAX_PER_LABEL = int(os.environ.get("GMAIL_MAX_PER_SYNC", "50"))
LABELS = [x.strip().upper() for x in os.environ.get("GMAIL_LABELS", "INBOX").split(",") if x.strip()]
BATCH = 25   # messages fetched per Google request

_lock = threading.Lock()
_state = {"syncing": False, "done": 0, "todo": 0}


def progress():
    return dict(_state)


def _decode(raw_b64):
    return base64.urlsafe_b64decode(raw_b64 + "=" * (-len(raw_b64) % 4))


def _list_ids(service, label):
    resp = service.users().messages().list(
        userId="me", labelIds=[label], maxResults=MAX_PER_LABEL,
        includeSpamTrash=(label == "SPAM"),
    ).execute()
    return [m["id"] for m in resp.get("messages", [])]


def _fetch_raw(service, ids):
    """Fetch many messages in ONE request. Returns ({id: message}, [failed ids])."""
    got, failed = {}, []

    def cb(request_id, response, exception):
        if exception is not None:
            failed.append(request_id)
        else:
            got[request_id] = response

    batch = service.new_batch_http_request(callback=cb)
    for mid in ids:
        batch.add(service.users().messages().get(userId="me", id=mid, format="raw"),
                  request_id=mid)
    batch.execute()
    return got, failed


def _analyse_message(message_id, msg):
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
    _state.update(syncing=True, done=0, todo=0)
    try:
        creds = gmail_auth.load_credentials()
        if creds is None:
            return {"status": "not_connected"}
        service = gmail_auth.gmail_service(creds)
        if not store.get_meta("account_email"):
            store.set_meta("account_email", gmail_auth.account_email(service))

        todo, seen = [], set()
        for label in LABELS:
            ids = _list_ids(service, label)
            known = store.known_ids(ids)
            for mid in reversed(ids):                       # oldest first
                if mid not in known and mid not in seen:
                    seen.add(mid)
                    todo.append(mid)
        _state["todo"] = len(todo)

        analysed = failed = 0
        for i in range(0, len(todo), BATCH):
            chunk = todo[i:i + BATCH]
            got, bad = _fetch_raw(service, chunk)
            for mid in bad:                                 # one retry, one at a time
                try:
                    got[mid] = service.users().messages().get(
                        userId="me", id=mid, format="raw").execute()
                except Exception:
                    log.warning("Could not fetch %s, will retry next sync", mid)
            for mid in chunk:
                if mid in got:
                    if _analyse_message(mid, got[mid]):
                        analysed += 1
                    else:
                        failed += 1
                _state["done"] += 1

        store.set_meta("last_sync_at", str(int(time.time())))
        store.set_meta("last_error", "")
        return {"status": "ok", "new": analysed, "errors": failed}
    except Exception as exc:
        log.exception("Gmail sync failed")
        store.set_meta("last_error",
                       f"Last sync failed ({type(exc).__name__}). It will retry automatically.")
        return {"status": "failed"}
    finally:
        _state["syncing"] = False
        _lock.release()


def start_background():
    """Start a sync without making the page wait. Returns False if one is running."""
    if _state["syncing"]:
        return False
    _state["syncing"] = True
    threading.Thread(target=sync_once, daemon=True).start()
    return True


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
