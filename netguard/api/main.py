import logging
import os
import re
from contextlib import asynccontextmanager
from time import monotonic
from uuid import uuid4

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse

from netguard.api.auth import current_user, read_token, warn_about_defaults
from netguard.api.protection import MAX_BODY_BYTES, build_limiters
from netguard.api.routers import alerts, analysis, auth, detection
from netguard.logging_setup import log_context, setup_logging
from netguard.services import InvalidConfigError

setup_logging()
log = logging.getLogger("netguard.api")

REQUEST_ID_RE = re.compile(r"[A-Za-z0-9-]{1,64}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.limiter, app.state.login_limiter = build_limiters()
    warn_about_defaults()
    # W kontenerze (NETGUARD_INIT_DB=1) API samo tworzy tabele przy starcie.
    # Lokalnie i w testach nic się nie zmienia: tabele tworzy init_db() wywołane ręcznie.
    if os.getenv("NETGUARD_INIT_DB") == "1":
        from netguard.db import init_db

        init_db()
    log.info("NetGuard API started (pid=%d)", os.getpid())
    yield
    log.info("NetGuard API stopping (pid=%d)", os.getpid())


app = FastAPI(
    title="NetGuard API",
    version="0.1.0",
    description="Network anomaly detection API",
    lifespan=lifespan,
)


def _rejection(request: Request, address: str):
    """Odpowiedź 401/413/429, zanim zaczniemy czytać treść żądania; None, gdy może przejść."""
    path = request.url.path
    if not path.startswith("/api/"):
        return None
    limiter = request.app.state.login_limiter if path == "/api/v1/auth/login" else request.app.state.limiter
    wait = limiter.retry_after(address)
    if wait:
        log.warning("rate limit: ip=%s %s %s", address, request.method, path)
        return JSONResponse({"detail": "Zbyt wiele żądań. Spróbuj za chwilę."}, 429,
                            headers={"Retry-After": str(int(wait) + 1)})
    # FastAPI odbiera cały plik przed sprawdzeniem zależności, więc token uploadu sprawdzamy tutaj
    if path == "/api/v1/analysis/pcap" and request.method == "POST":
        scheme, _, token_value = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or read_token(token_value) is None:
            log.warning("unauthenticated pcap upload refused: ip=%s", address)
            return JSONResponse({"detail": "Wymagane zalogowanie (brak tokenu albo token nieważny)."}, 401,
                                headers={"WWW-Authenticate": "Bearer"})
    length = request.headers.get("content-length", "")
    if path != "/api/v1/analysis/pcap" and length.isdigit() and int(length) > MAX_BODY_BYTES:
        log.warning("body too large: ip=%s %s %s bytes=%s", address, request.method, path, length)
        return JSONResponse({"detail": "Treść żądania przekracza 10 MB."}, 413)
    return None


@app.middleware("http")
async def protect_and_log(request: Request, call_next):
    incoming = request.headers.get("x-request-id", "")
    request_id = incoming if REQUEST_ID_RE.fullmatch(incoming) else uuid4().hex[:12]
    token = log_context.set(request_id)
    address = request.client.host if request.client else "?"
    started = monotonic()
    try:
        response = _rejection(request, address)
        if response is None:
            try:
                response = await call_next(request)
            except Exception:
                log.exception("unhandled error: %s %s", request.method, request.url.path)
                response = JSONResponse({"detail": "Błąd wewnętrzny serwera.", "request_id": request_id}, 500)
        # healthcheck co kilka sekund zaśmiecałby logi
        level = logging.DEBUG if request.url.path == "/health" else logging.INFO
        log.log(level, "%s %s -> %d in %d ms user=%s ip=%s", request.method, request.url.path,
                response.status_code, (monotonic() - started) * 1000,
                getattr(request.state, "user", "-"), address)
        response.headers["X-Request-ID"] = request_id
        return response
    finally:
        log_context.reset(token)


@app.exception_handler(InvalidConfigError)
def invalid_config_handler(request: Request, error: InvalidConfigError):
    return JSONResponse(status_code=422, content={"detail": str(error)})


@app.get("/health", tags=["system"])
def health():
    return {"status": "ok"}


app.include_router(auth.router)
for router in (analysis.router, detection.router, alerts.router):
    app.include_router(router, dependencies=[Depends(current_user)])
