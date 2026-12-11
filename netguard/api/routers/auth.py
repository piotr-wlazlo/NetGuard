import logging
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from netguard.api.auth import User, authenticate, current_user, issue_token

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
log = logging.getLogger(__name__)


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class UserOut(BaseModel):
    username: str
    role: str


class TokenOut(UserOut):
    token: str
    expires_at: datetime


@router.post("/login", response_model=TokenOut)
def login(payload: LoginIn, request: Request):
    address = request.client.host if request.client else "?"
    user = authenticate(payload.username, payload.password)
    if user is None:
        log.warning("login failed: user=%r ip=%s", payload.username, address)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Błędny login lub hasło.")
    token, expires_at = issue_token(user)
    log.info("login: user=%s role=%s ip=%s", user.name, user.role, address)
    return TokenOut(username=user.name, role=user.role, token=token,
                    expires_at=datetime.fromtimestamp(expires_at, tz=timezone.utc))


@router.get("/me", response_model=UserOut)
def me(user: Annotated[User, Depends(current_user)]):
    return UserOut(username=user.name, role=user.role)
