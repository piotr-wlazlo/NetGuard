"""Uwierzytelnianie i autoryzacja.

Dwie role:
  admin    - wszystko, w tym operacje administracyjne (zmiana i reset progów detekcji, usuwanie alertów)
  operator - przeglądanie, uruchamianie analiz, import PCAP, zmiana statusu alertów

Logowanie (POST /api/v1/auth/login) wydaje podpisany token HMAC-SHA256 z terminem ważności,
który klient wysyła w nagłówku „Authorization: Bearer …”. Serwer nie przechowuje sesji,
więc token działa w każdym procesie i instancji, które znają ten sam NETGUARD_SECRET_KEY.

Zmienne środowiskowe: NETGUARD_ADMIN_PASSWORD, NETGUARD_OPERATOR_PASSWORD (loginy: admin, operator),
NETGUARD_SECRET_KEY, NETGUARD_TOKEN_TTL_SECONDS (domyślnie 8 godzin).
"""
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from dataclasses import dataclass
from typing import Annotated, Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

log = logging.getLogger(__name__)

ADMIN, OPERATOR = "admin", "operator"
DEFAULT_PASSWORDS = {ADMIN: "netguard-admin", OPERATOR: "netguard-operator"}
TOKEN_TTL_SECONDS = int(os.getenv("NETGUARD_TOKEN_TTL_SECONDS", str(8 * 3600)))

_SECRET = (os.getenv("NETGUARD_SECRET_KEY") or secrets.token_hex(32)).encode()


@dataclass(frozen=True)
class User:
    name: str
    role: str


def _password(role: str) -> str:
    return os.getenv(f"NETGUARD_{role.upper()}_PASSWORD") or DEFAULT_PASSWORDS[role]


def warn_about_defaults() -> None:
    for role, default in DEFAULT_PASSWORDS.items():
        if _password(role) == default:
            log.warning("account %r uses the default password; set NETGUARD_%s_PASSWORD", role, role.upper())
    if not os.getenv("NETGUARD_SECRET_KEY"):
        log.warning("NETGUARD_SECRET_KEY is not set: using a random key (tokens expire on restart, "
                    "set the variable when running more than one process)")


def authenticate(username: str, password: str) -> Optional[User]:
    for role in DEFAULT_PASSWORDS:
        # porównujemy zawsze oba konta i w stałym czasie, żeby nie zdradzać, który login istnieje
        name_ok = hmac.compare_digest(username.encode(), role.encode())
        password_ok = hmac.compare_digest(password.encode(), _password(role).encode())
        if name_ok and password_ok:
            return User(role, role)
    return None


def _encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _sign(payload: str) -> str:
    return _encode(hmac.new(_SECRET, payload.encode(), hashlib.sha256).digest())


def issue_token(user: User, ttl_seconds: int = TOKEN_TTL_SECONDS) -> tuple[str, int]:
    expires_at = int(time.time()) + ttl_seconds
    payload = _encode(json.dumps({"sub": user.name, "role": user.role, "exp": expires_at}).encode())
    return f"{payload}.{_sign(payload)}", expires_at


def read_token(token: str) -> Optional[User]:
    payload, _, signature = token.partition(".")
    if not hmac.compare_digest(signature.encode(), _sign(payload).encode()):
        return None
    data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    if data["exp"] < time.time() or data["role"] not in DEFAULT_PASSWORDS:
        return None
    return User(data["sub"], data["role"])


bearer = HTTPBearer(auto_error=False)


def current_user(
    request: Request,
    credentials: Annotated[Optional[HTTPAuthorizationCredentials], Depends(bearer)],
) -> User:
    user = read_token(credentials.credentials) if credentials else None
    if user is None:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Wymagane zalogowanie (brak tokenu albo token nieważny).",
            headers={"WWW-Authenticate": "Bearer"},
        )
    request.state.user = user.name
    return user


def require_admin(request: Request, user: Annotated[User, Depends(current_user)]) -> User:
    if user.role != ADMIN:
        log.warning("forbidden: user=%s %s %s", user.name, request.method, request.url.path)
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Ta operacja wymaga roli administratora.")
    return user
