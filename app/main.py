import base64
import hashlib
import hmac
import html
import json
import logging
import os
import re
import secrets
import sqlite3
import tempfile
import time
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response
from starlette.datastructures import UploadFile

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
logger = logging.getLogger("datavault")

MAX_UPLOAD_BYTES = 25 * 1024 * 1024
MAX_REQUEST_BYTES = MAX_UPLOAD_BYTES + 1024 * 1024
SESSION_TTL_SECONDS = 8 * 60 * 60
PASSWORD_ITERATIONS = 600_000
AUTH_WINDOW_SECONDS = 15 * 60
MAX_LOGIN_FAILURES = 5
DOCUMENT_ID_RE = re.compile(r"^[0-9a-f]{32}$")
COOKIE_NAME = "datavault_session"
PREAUTH_COOKIE_NAME = "datavault_preauth"


class ConfigurationError(RuntimeError):
    pass


def load_settings() -> dict:
    password = os.getenv("VAULT_PASSWORD", "")
    secret_key = os.getenv("SECRET_KEY", "")
    if len(password) < 14:
        raise ConfigurationError("VAULT_PASSWORD must be at least 14 characters.")
    if len(secret_key) < 32:
        raise ConfigurationError("SECRET_KEY must be at least 32 characters.")

    return {
        "password": password,
        "secret_key": secret_key.encode("utf-8"),
        "cookie_secure": os.getenv("VAULT_COOKIE_SECURE", "true").lower()
        in {"true", "1", "yes"},
        "data_dir": Path(os.getenv("DATA_DIR", "/data")),
    }


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def make_token(payload: dict, secret_key: bytes) -> str:
    encoded = _b64encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    signature = hmac.new(secret_key, encoded.encode("ascii"), hashlib.sha256).digest()
    return f"{encoded}.{_b64encode(signature)}"


def read_token(token: str | None, secret_key: bytes, purpose: str) -> dict | None:
    if not token or len(token) > 2048:
        return None
    try:
        encoded, supplied_signature = token.split(".", 1)
        expected_signature = hmac.new(
            secret_key, encoded.encode("ascii"), hashlib.sha256
        ).digest()
        if not hmac.compare_digest(_b64decode(supplied_signature), expected_signature):
            return None
        payload = json.loads(_b64decode(encoded))
        if (
            not isinstance(payload, dict)
            or payload.get("purpose") != purpose
            or not isinstance(payload.get("exp"), int)
            or payload["exp"] < int(time.time())
        ):
            return None
        return payload
    except (ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError):
        return None


def make_cookie_token(purpose: str, secret_key: bytes) -> tuple[str, str]:
    csrf = secrets.token_urlsafe(24)
    token = make_token(
        {
            "csrf": csrf,
            "exp": int(time.time()) + SESSION_TTL_SECONDS,
            "purpose": purpose,
        },
        secret_key,
    )
    return token, csrf


def check_password(candidate: str, configured: str, secret_key: bytes) -> bool:
    derived_candidate = hashlib.pbkdf2_hmac(
        "sha256", candidate.encode("utf-8"), secret_key[:16], PASSWORD_ITERATIONS
    )
    derived_configured = hashlib.pbkdf2_hmac(
        "sha256", configured.encode("utf-8"), secret_key[:16], PASSWORD_ITERATIONS
    )
    return hmac.compare_digest(derived_candidate, derived_configured)


def sanitize_filename(filename: str | None) -> str:
    clean = (filename or "upload").replace("\\", "/").split("/")[-1]
    clean = "".join(char for char in clean if char.isprintable() and char not in "\r\n")
    clean = clean.strip().strip(".")
    return (clean or "upload")[:180]


@contextmanager
def database_connection(path: Path):
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout = 5000")
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def initialize_storage(data_dir: Path) -> None:
    data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    data_dir.chmod(0o700)
    files_dir = data_dir / "files"
    files_dir.mkdir(mode=0o700, exist_ok=True)
    files_dir.chmod(0o700)
    with database_connection(data_dir / "vault.sqlite3") as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS documents (
                id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                size INTEGER NOT NULL,
                uploaded_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS login_attempts (
                address TEXT PRIMARY KEY,
                attempts INTEGER NOT NULL,
                window_started INTEGER NOT NULL,
                blocked_until INTEGER NOT NULL DEFAULT 0
            )
            """
        )


def client_address(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def login_retry_after(request: Request) -> int:
    settings = request.app.state.settings
    now = int(time.time())
    with database_connection(settings["data_dir"] / "vault.sqlite3") as connection:
        attempt = connection.execute(
            "SELECT window_started, blocked_until FROM login_attempts WHERE address = ?",
            (client_address(request),),
        ).fetchone()
    if not attempt or attempt["window_started"] + AUTH_WINDOW_SECONDS <= now:
        return 0
    return max(0, attempt["blocked_until"] - now)


def record_login_failure(request: Request) -> int:
    settings = request.app.state.settings
    now = int(time.time())
    address = client_address(request)
    with database_connection(settings["data_dir"] / "vault.sqlite3") as connection:
        attempt = connection.execute(
            "SELECT attempts, window_started FROM login_attempts WHERE address = ?",
            (address,),
        ).fetchone()
        if not attempt or attempt["window_started"] + AUTH_WINDOW_SECONDS <= now:
            attempts = 1
            window_started = now
        else:
            attempts = attempt["attempts"] + 1
            window_started = attempt["window_started"]
        blocked_until = (
            now + AUTH_WINDOW_SECONDS if attempts >= MAX_LOGIN_FAILURES else 0
        )
        connection.execute(
            """
            INSERT INTO login_attempts (address, attempts, window_started, blocked_until)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(address) DO UPDATE SET
                attempts = excluded.attempts,
                window_started = excluded.window_started,
                blocked_until = excluded.blocked_until
            """,
            (address, attempts, window_started, blocked_until),
        )
    return max(0, blocked_until - now)


def clear_login_failures(request: Request) -> None:
    settings = request.app.state.settings
    with database_connection(settings["data_dir"] / "vault.sqlite3") as connection:
        connection.execute(
            "DELETE FROM login_attempts WHERE address = ?", (client_address(request),)
        )


def csrf_from_request(request: Request, cookie_name: str, purpose: str) -> str | None:
    settings = request.app.state.settings
    payload = read_token(
        request.cookies.get(cookie_name), settings["secret_key"], purpose
    )
    return payload.get("csrf") if payload else None


def validate_csrf(request: Request, form, cookie_name: str, purpose: str) -> None:
    expected = csrf_from_request(request, cookie_name, purpose)
    supplied = form.get("csrf")
    if not expected or not isinstance(supplied, str) or not hmac.compare_digest(
        expected, supplied
    ):
        raise HTTPException(status_code=403, detail="Invalid or expired form token.")


def session_is_valid(request: Request) -> bool:
    settings = request.app.state.settings
    return (
        read_token(
            request.cookies.get(COOKIE_NAME), settings["secret_key"], "session"
        )
        is not None
    )


def page(title: str, content: str, status_code: int = 200) -> HTMLResponse:
    document = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>{html.escape(title)} · DataVault</title>
  <style>
    :root {{ color-scheme: light dark; font-family: system-ui, sans-serif; }}
    body {{ max-width: 760px; margin: 3rem auto; padding: 0 1rem; line-height: 1.5; }}
    header, .row {{ display: flex; align-items: center; justify-content: space-between; gap: 1rem; }}
    form {{ margin: 1rem 0; }}
    input, button {{ font: inherit; padding: .55rem; }}
    input[type=file], input[type=password] {{ max-width: 100%; }}
    li {{ padding: .65rem 0; border-bottom: 1px solid #8886; }}
    .muted {{ opacity: .75; }}
    .error {{ color: #d33; }}
    .actions {{ display: flex; gap: .75rem; align-items: center; }}
    .actions form {{ margin: 0; }}
  </style>
</head>
<body>
{content}
</body>
</html>"""
    response = HTMLResponse(document, status_code=status_code)
    response.headers["Cache-Control"] = "no-store"
    return response


def login_page(csrf: str, error: str = "", status_code: int = 200) -> HTMLResponse:
    error_html = f'<p class="error">{html.escape(error)}</p>' if error else ""
    content = f"""<main>
  <h1>DataVault</h1>
  <p class="muted">Sign in to your private file vault.</p>
  {error_html}
  <form method="post" action="/login">
    <input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}">
    <label for="password">Vault password</label><br>
    <input id="password" name="password" type="password" autocomplete="current-password"
      required minlength="14" autofocus>
    <button type="submit">Sign in</button>
  </form>
</main>"""
    return page("Sign in", content, status_code)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = load_settings()
    initialize_storage(settings["data_dir"])
    app.state.settings = settings
    yield


app = FastAPI(title="DataVault", docs_url=None, redoc_url=None, lifespan=lifespan)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_REQUEST_BYTES:
                return Response("Request too large.", status_code=413)
        except ValueError:
            return Response("Invalid Content-Length.", status_code=400)

    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'",
    )
    response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/login", response_class=HTMLResponse)
async def login_get(request: Request):
    if session_is_valid(request):
        return RedirectResponse("/", status_code=303)
    settings = request.app.state.settings
    token, csrf = make_cookie_token("preauth", settings["secret_key"])
    response = login_page(csrf)
    response.set_cookie(
        PREAUTH_COOKIE_NAME,
        token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        secure=settings["cookie_secure"],
        samesite="strict",
        path="/",
    )
    return response


@app.post("/login")
async def login_post(request: Request):
    form = await request.form(max_files=0, max_fields=4)
    validate_csrf(request, form, PREAUTH_COOKIE_NAME, "preauth")
    settings = request.app.state.settings
    retry_after = login_retry_after(request)
    if retry_after:
        response = login_page(
            csrf_from_request(request, PREAUTH_COOKIE_NAME, "preauth") or "",
            "Too many sign-in attempts. Try again later.",
            429,
        )
        response.headers["Retry-After"] = str(retry_after)
        return response
    password = form.get("password")
    if not isinstance(password, str) or not check_password(
        password, settings["password"], settings["secret_key"]
    ):
        csrf = csrf_from_request(request, PREAUTH_COOKIE_NAME, "preauth") or ""
        retry_after = record_login_failure(request)
        response = login_page(
            csrf,
            "Too many sign-in attempts. Try again later."
            if retry_after
            else "Incorrect password.",
            429 if retry_after else 401,
        )
        if retry_after:
            response.headers["Retry-After"] = str(retry_after)
        return response

    clear_login_failures(request)
    token, _ = make_cookie_token("session", settings["secret_key"])
    response = RedirectResponse("/", status_code=303)
    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        secure=settings["cookie_secure"],
        samesite="strict",
        path="/",
    )
    response.delete_cookie(PREAUTH_COOKIE_NAME, path="/", samesite="strict")
    return response


@app.post("/logout")
async def logout(request: Request):
    if not session_is_valid(request):
        return RedirectResponse("/login", status_code=303)
    form = await request.form(max_files=0, max_fields=4)
    validate_csrf(request, form, COOKIE_NAME, "session")
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(COOKIE_NAME, path="/", samesite="strict")
    return response


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    if not session_is_valid(request):
        return RedirectResponse("/login", status_code=303)
    settings = request.app.state.settings
    with database_connection(settings["data_dir"] / "vault.sqlite3") as connection:
        documents = connection.execute(
            "SELECT id, filename, size, uploaded_at FROM documents ORDER BY uploaded_at DESC"
        ).fetchall()
    csrf = csrf_from_request(request, COOKIE_NAME, "session") or ""
    items = []
    for document in documents:
        filename = html.escape(document["filename"])
        size = f'{document["size"]:,} bytes'
        uploaded = html.escape(document["uploaded_at"])
        document_id = html.escape(document["id"])
        items.append(
            f"""<li><div class="row">
  <div><a href="/files/{document_id}">{filename}</a>
    <div class="muted">{size} · {uploaded}</div></div>
  <form method="post" action="/files/{document_id}/delete">
    <input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}">
    <button type="submit" aria-label="Delete {filename}">Delete</button>
  </form>
</div></li>"""
        )
    file_list = "<ul>" + "".join(items) + "</ul>" if items else "<p>No files yet.</p>"
    content = f"""<header><h1>DataVault</h1>
  <form method="post" action="/logout">
    <input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}">
    <button type="submit">Sign out</button>
  </form>
</header>
<section>
  <h2>Upload a file</h2>
  <p class="muted">Maximum file size: 25 MB.</p>
  <form method="post" action="/upload" enctype="multipart/form-data">
    <input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}">
    <input type="file" name="file" required>
    <button type="submit">Upload</button>
  </form>
</section>
<section><h2>Your files</h2>{file_list}</section>"""
    return page("Your files", content)


@app.post("/upload")
async def upload(request: Request):
    if not session_is_valid(request):
        return RedirectResponse("/login", status_code=303)
    form = await request.form(max_files=1, max_fields=4)
    validate_csrf(request, form, COOKIE_NAME, "session")
    upload_file = form.get("file")
    if not isinstance(upload_file, UploadFile):
        raise HTTPException(status_code=400, detail="Choose a file to upload.")

    settings = request.app.state.settings
    filename = sanitize_filename(upload_file.filename)
    document_id = secrets.token_hex(16)
    files_dir = settings["data_dir"] / "files"
    final_path = files_dir / document_id
    temporary_path = None
    total = 0
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=files_dir, prefix=".upload-", delete=False
        ) as target:
            temporary_path = Path(target.name)
            while chunk := await upload_file.read(64 * 1024):
                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    raise HTTPException(
                        status_code=413, detail="Maximum file size is 25 MB."
                    )
                target.write(chunk)
            target.flush()
            os.fsync(target.fileno())

        os.replace(temporary_path, final_path)
        uploaded_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with database_connection(settings["data_dir"] / "vault.sqlite3") as connection:
            connection.execute(
                "INSERT INTO documents (id, filename, size, uploaded_at) VALUES (?, ?, ?, ?)",
                (document_id, filename, total, uploaded_at),
            )
    except HTTPException:
        if temporary_path:
            temporary_path.unlink(missing_ok=True)
        raise
    except OSError:
        logger.exception("Could not save an uploaded file")
        if temporary_path:
            temporary_path.unlink(missing_ok=True)
        final_path.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail="Could not save the file.")
    except sqlite3.Error:
        logger.exception("Could not record uploaded file metadata")
        if temporary_path:
            temporary_path.unlink(missing_ok=True)
        final_path.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail="Could not save the file.")
    finally:
        await upload_file.close()
    return RedirectResponse("/", status_code=303)


@app.get("/files/{document_id}")
async def download(request: Request, document_id: str):
    if not session_is_valid(request):
        return RedirectResponse("/login", status_code=303)
    if not DOCUMENT_ID_RE.fullmatch(document_id):
        raise HTTPException(status_code=404, detail="File not found.")
    settings = request.app.state.settings
    with database_connection(settings["data_dir"] / "vault.sqlite3") as connection:
        document = connection.execute(
            "SELECT filename, size FROM documents WHERE id = ?", (document_id,)
        ).fetchone()
    file_path = settings["data_dir"] / "files" / document_id
    if not document or not file_path.is_file():
        raise HTTPException(status_code=404, detail="File not found.")
    return FileResponse(
        file_path,
        media_type="application/octet-stream",
        filename=document["filename"],
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )


@app.post("/files/{document_id}/delete")
async def delete(request: Request, document_id: str):
    if not session_is_valid(request):
        return RedirectResponse("/login", status_code=303)
    form = await request.form(max_files=0, max_fields=4)
    validate_csrf(request, form, COOKIE_NAME, "session")
    if not DOCUMENT_ID_RE.fullmatch(document_id):
        raise HTTPException(status_code=404, detail="File not found.")
    settings = request.app.state.settings
    file_path = settings["data_dir"] / "files" / document_id
    with database_connection(settings["data_dir"] / "vault.sqlite3") as connection:
        document = connection.execute(
            "SELECT id FROM documents WHERE id = ?", (document_id,)
        ).fetchone()
        if not document:
            raise HTTPException(status_code=404, detail="File not found.")
        try:
            file_path.unlink(missing_ok=True)
        except OSError:
            logger.exception("Could not delete stored file %s", document_id)
            raise HTTPException(status_code=500, detail="Could not delete the file.")
        connection.execute("DELETE FROM documents WHERE id = ?", (document_id,))
    return RedirectResponse("/", status_code=303)
