"""FastAPI app wiring the public login + the normalized protected endpoint."""
import jwt
from fastapi import Depends, FastAPI
from fastapi.security import HTTPAuthorizationCredentials

from app.auth.public import issue_public_token
from app.config import Settings, get_settings
from app.models import LoginRequest, LoginResponse, Principal, TokenInfo
from app.security import bearer_scheme, get_current_user

app = FastAPI(
    title="Token Normalization Layer POC",
    description=(
        "One protected endpoint (`/me`) that works with both an Entra ID token "
        "and a backend-issued token, normalized to a single `Principal`."
    ),
)


@app.get("/health")
def health() -> dict:
    """Unauthenticated liveness check."""
    return {"status": "ok"}


@app.post("/auth/public/login", response_model=LoginResponse, tags=["auth"])
def public_login(
    body: LoginRequest,
    settings: Settings = Depends(get_settings),
) -> LoginResponse:
    """Generate a backend JWT from a name + email (the public users' token source)."""
    token, expires_in = issue_public_token(body.name, str(body.email), settings)
    return LoginResponse(access_token=token, expires_in=expires_in)


@app.get("/me", response_model=Principal, tags=["protected"])
def me(user: Principal = Depends(get_current_user)) -> Principal:
    """Return the normalized caller identity.

    Accepts either a backend-issued token or an Entra ID token in the
    `Authorization: Bearer ...` header — same code path, same response shape,
    differing only in `auth_source`.
    """
    return user


@app.get("/me/token", response_model=TokenInfo, tags=["protected"])
def me_token(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    user: Principal = Depends(get_current_user),
) -> TokenInfo:
    """Debug helper: show the current bearer token, its claims and identity.

    `get_current_user` still fully validates the token first (so an invalid
    token yields 401). The claims here are decoded WITHOUT signature
    verification purely for inspection — never trust them for authz.
    """
    claims = jwt.decode(credentials.credentials, options={"verify_signature": False})
    return TokenInfo(token=credentials.credentials, claims=claims, principal=user)
