import asyncio
import json
import logging
import re
import secrets
import time
from datetime import datetime
from email.utils import parseaddr
from urllib.parse import urlparse

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from analyzer.scoring import MAX_PER_CATEGORY
from integrations import gmail_auth, gmail_sync, store

log = logging.getLogger("gmail")
store.init()

LOCAL_HOSTS = {"127.0.0.1", "::1", "localhost"}
STATE_COOKIE = "gmail_oauth_state"
PENDING = {}   # oauth state -> (pkce verifier, created_at)
VERDICTS = {"high": "High", "medium": "Medium", "low": "Low", "error": "Error"}


def local_only(request: Request):
    host = request.client.host if request.client else ""
    if host not in LOCAL_HOSTS:
        raise HTTPException(status_code=403,
                            detail="The Gmail pages are only available from this computer.")


def same_origin(request: Request):
    origin = request.headers.get("origin")
    if origin and urlparse(origin).netloc != request.headers.get("host"):
        raise HTTPException(status_code=403, detail="Cross-site request blocked.")


router = APIRouter(prefix="/gmail", dependencies=[Depends(local_only)])


def _fmt(ms):
    return datetime.fromtimestamp(ms / 1000).strftime("%d %b, %H:%M") if ms else ""


def _prune():
    cutoff = time.time() - 600
    for state in [s for s, (_, t) in PENDING.items() if t < cutoff]:
        PENDING.pop(state, None)


@router.get("", response_class=HTMLResponse)
def dashboard(request: Request, verdict: str = ""):
    selected = VERDICTS.get(verdict.lower())
    rows = []
    for r in store.list_results(selected):
        labels = (r["labels"] or "").split(",")
        rows.append({
            "id": r["message_id"],
            "verdict": r["verdict"],
            "total": r["total"],
            "name": parseaddr(r["sender"] or "")[0] or parseaddr(r["sender"] or "")[1] or "(unknown sender)",
            "addr": parseaddr(r["sender"] or "")[1],
            "subject": r["subject"] or "(no subject)",
            "when": _fmt(r["received_at"]),
            "gmail": "Spam" if "SPAM" in labels else "Inbox",
        })
    last_sync = store.get_meta("last_sync_at")
    return request.app.state.templates.TemplateResponse(request, "inbox.html", {
        "configured": gmail_auth.is_configured(),
        "connected": gmail_auth.is_connected(),
        "account": store.get_meta("account_email"),
        "last_sync": _fmt(int(last_sync) * 1000) if last_sync else "",
        "last_error": store.get_meta("last_error"),
        "counts": store.counts(),
        "rows": rows,
        "selected": selected,
        "poll_seconds": gmail_sync.POLL_SECONDS,
        "progress": gmail_sync.progress(),
    })


@router.get("/status")
def status():
    c = store.counts()
    return JSONResponse({
        "connected": gmail_auth.is_connected(),
        "account": store.get_meta("account_email"),
        "last_sync_at": store.get_meta("last_sync_at"),
        "last_error": store.get_meta("last_error"),
        "total": c["total"],
        **gmail_sync.progress(),
        "counts": {k: c[k] for k in ("High", "Medium", "Low", "Error")},
    })


@router.get("/connect")
def connect():
    if not gmail_auth.is_configured():
        raise HTTPException(status_code=400,
                            detail="Gmail is not set up yet. Add credentials/client_secret.json first.")
    url, state, verifier = gmail_auth.start_authorization()
    _prune()
    PENDING[state] = (verifier, time.time())
    resp = RedirectResponse(url, status_code=302)
    resp.set_cookie(STATE_COOKIE, state, max_age=600, httponly=True,
                    samesite="lax", path="/gmail")
    return resp


@router.get("/callback")
async def callback(request: Request, background: BackgroundTasks,
                   code: str = "", state: str = "", error: str = ""):
    if error:
        detail = ("You declined access, so Gmail was not connected."
                  if error == "access_denied" else "Google did not grant access.")
        raise HTTPException(status_code=400, detail=detail)

    cookie = request.cookies.get(STATE_COOKIE, "")
    pending = PENDING.pop(state, None)
    if (not pending or not code
            or not secrets.compare_digest(cookie.encode(), state.encode())):
        raise HTTPException(
            status_code=400,
            detail="The sign-in session did not match or has expired. "
                   "Open the app at http://127.0.0.1:8000 and try Connect Gmail again.")
    try:
        creds = await asyncio.to_thread(gmail_auth.finish_authorization, code, pending[0])
        email = await asyncio.to_thread(
            lambda: gmail_auth.account_email(gmail_auth.gmail_service(creds)))
    except Exception:
        log.exception("Gmail sign-in failed")
        raise HTTPException(status_code=502,
                            detail="Could not complete the Gmail sign-in. Check the setup and try again.")
    store.set_meta("account_email", email)
    store.set_meta("last_error", "")
    gmail_sync.start_background()
    resp = RedirectResponse("/gmail", status_code=303)
    resp.delete_cookie(STATE_COOKIE, path="/gmail")
    return resp


@router.post("/sync")
async def sync_now(request: Request):
    same_origin(request)
    gmail_sync.start_background()
    return RedirectResponse("/gmail", status_code=303)


@router.post("/disconnect")
async def disconnect(request: Request):
    same_origin(request)
    await asyncio.to_thread(gmail_sync.disconnect_and_wipe)
    return RedirectResponse("/gmail", status_code=303)


@router.post("/clear")
def clear(request: Request):
    same_origin(request)
    store.clear_results()
    store.set_meta("last_sync_at", "")
    return RedirectResponse("/gmail", status_code=303)


@router.get("/messages/{message_id}", response_class=HTMLResponse)
def message(request: Request, message_id: str):
    if not re.fullmatch(r"[0-9a-fA-F]{1,40}", message_id):
        raise HTTPException(status_code=404, detail="That message was not found.")
    row = store.get_result(message_id)
    if not row:
        raise HTTPException(status_code=404, detail="That message is not in the stored results.")
    if not row["report_json"]:
        raise HTTPException(status_code=422, detail="This message could not be analysed.")
    report = json.loads(row["report_json"])
    # Same report page the .eml upload uses
    return request.app.state.templates.TemplateResponse(request, "report.html", {
        "r": report,
        "meter_pos": max(2, min(report["total"], 98)),
        "notes": request.app.state.section_notes,
        "cap": MAX_PER_CATEGORY,
    })
