"""Backend-issued ("public") JWTs: minting, validation, and claim mapping.

These are the tokens handed out by `POST /auth/public/login`. They are signed
symmetrically (HS256) with a secret we control, which is what distinguishes
them from Entra's asymmetrically-signed (RS256) tokens.
"""
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import HTTPException, status

from app.config import Settings
from app.models import Principal

ALGORITHM = "HS256"


def issue_public_token(name: str, email: str, settings: Settings) -> tuple[str, int]:
    """Mint a backend JWT from a name + email. Returns (token, expires_in_seconds)."""
    now = datetime.now(timezone.utc)
    expires_in = settings.public_token_ttl_min * 60
    claims = {
        # `sub` is the stable id; for this POC we derive it from the email.
        "sub": email.lower(),
        "email": email,
        "name": name,
        "iss": settings.public_issuer,
        "aud": settings.public_audience,
        "iat": now,
        "exp": now + timedelta(seconds=expires_in),
    }
    token = jwt.encode(claims, settings.public_jwt_secret, algorithm=ALGORITHM)
    return token, expires_in


def validate_public_token(token: str, settings: Settings) -> dict:
    """Verify signature, issuer, audience and expiry. Returns decoded claims."""
    try:
        return jwt.decode(
            token,
            settings.public_jwt_secret,
            algorithms=[ALGORITHM],
            audience=settings.public_audience,
            issuer=settings.public_issuer,
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid backend token: {exc}",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def map_public_claims(claims: dict) -> Principal:
    """Project backend-token claims onto the normalized `Principal`."""
    return Principal(
        subject=claims["sub"],
        email=claims.get("email"),
        name=claims.get("name"),
        roles=claims.get("roles", []),
        auth_source="public",
    )
