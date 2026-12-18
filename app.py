import asyncio
import os
from contextlib import asynccontextmanager, suppress
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException

from analyzer.parser import parse_eml_bytes
from analyzer.scoring import MAX_PER_CATEGORY, analyze
from integrations.gmail_routes import router as gmail_router
from integrations.gmail_sync import disconnect_and_wipe, sync_loop

BASE = Path(__file__).parent
MAX_BYTES = 5 * 1024 * 1024  # 5 MB upload limit

KEEP_LOGIN = os.environ.get("GMAIL_KEEP_LOGIN") == "1"


@asynccontextmanager
async def lifespan(app):
    # Session-only by default: start clean, and erase everything on shutdown.
    if not KEEP_LOGIN:
        await asyncio.to_thread(disconnect_and_wipe)
    task = asyncio.create_task(sync_loop())
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        if not KEEP_LOGIN:
            await asyncio.to_thread(disconnect_and_wipe)


app = FastAPI(title="Phishing Email Analyser", docs_url=None, redoc_url=None,
              openapi_url=None, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")

SECTION_NOTES = {
    "Authentication": "Did the sender prove who they are?",
    "URLs": "Where do the links really go?",
    "Attachments": "Is anything risky attached?",
    "Content": "Does the wording pressure you?",
}

ERROR_HINTS = {
    400: ("That file type isn't supported",
          "Export the email as an .eml file from your mail app, then upload it again."),
    404: ("Page not found",
          "Check the address, or go back to the upload page."),
    413: ("That file is too large",
          "Emails over 5 MB aren't accepted. Remove large attachments or export a smaller email."),
    422: ("We couldn't read that email",
          "The file may be damaged or not a real email. Try exporting it again as .eml."),
}


@app.exception_handler(StarletteHTTPException)
async def http_error(request: Request, exc: StarletteHTTPException):
    if request.url.path.startswith("/api/"):
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
    title, hint = ERROR_HINTS.get(exc.status_code, ("Something went wrong", "Go back and try again."))
    return templates.TemplateResponse(
        request, "error.html",
        {"title": title, "message": exc.detail, "hint": hint, "code": exc.status_code},
        status_code=exc.status_code,
    )


async def run_analysis(file: UploadFile):
    if not (file.filename or "").lower().endswith(".eml"):
        raise HTTPException(status_code=400, detail="Only .eml files are accepted.")
    raw = await file.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise HTTPException(status_code=413, detail="The file is larger than 5 MB.")
    try:
        return analyze(parse_eml_bytes(raw))
    except Exception:
        raise HTTPException(status_code=422, detail="The file could not be parsed as an email.")


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return templates.TemplateResponse(request, "index.html")


@app.post("/analyze", response_class=HTMLResponse)
async def analyze_page(request: Request, file: UploadFile = File(...)):
    report = await run_analysis(file)
    return templates.TemplateResponse(
        request, "report.html",
        {
            "r": report,
            "meter_pos": max(2, min(report["total"], 98)),
            "notes": SECTION_NOTES,
            "cap": MAX_PER_CATEGORY,
        },
    )


@app.post("/api/analyze")
async def analyze_api(file: UploadFile = File(...)):
    return await run_analysis(file)


app.state.templates = templates
app.state.section_notes = SECTION_NOTES
app.include_router(gmail_router)
