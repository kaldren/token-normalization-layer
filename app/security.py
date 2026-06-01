"""The token normalization layer.

`get_current_user` is the single FastAPI dependency every protected endpoint
uses. It accepts a bearer token from *either* issuer, validates it the correct
way, and returns a normalized `Principal` — so endpoints never branch on where
the token came from.
"""
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.auth import entra, public
from app.config import Settings, get_settings
from app.models import Principal

# Exposes the "Authorize" button in Swagger UI and pulls the bearer token.
bearer_scheme = HTTPBearer(auto_error=False)


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def _peek_issuer(token: str) -> str:
    """Read the `iss` claim WITHOUT verifying, to pick the right validator."""
    try:
        unverified = jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError as exc:
        raise _unauthorized(f"Malformed token: {exc}") from exc
    issuer = unverified.get("iss")
    if not issuer:
        raise _unauthorized("Token has no issuer (iss) claim")
    return issuer


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    settings: Settings = Depends(get_settings),
) -> Principal:
    if credentials is None:
        raise _unauthorized("Missing bearer token")

    token = credentials.credentials
    issuer = _peek_issuer(token)

    # Route to the matching validator based on the issuer, then normalize.
    if "login.microsoftonline.com" in issuer or "sts.windows.net" in issuer:
        claims = entra.validate_entra_token(token, settings)
        return entra.map_entra_claims(claims)

    if issuer == settings.public_issuer:
        claims = public.validate_public_token(token, settings)
        return public.map_public_claims(claims)

    raise _unauthorized(f"Unrecognized token issuer: {issuer}")
