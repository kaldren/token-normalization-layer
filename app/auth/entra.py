"""Entra ID (Azure AD) token validation and claim mapping.

Entra tokens are signed by Microsoft with RS256. We validate them against the
tenant's published JWKS (public keys), enforcing signature, audience, issuer
and expiry. `PyJWKClient` handles fetching and caching the signing keys for us.
"""
import jwt
from fastapi import HTTPException, status
from jwt import PyJWKClient

from app.config import Settings
from app.models import Principal

ALGORITHMS = ["RS256"]

# Cache one JWKS client per tenant JWKS URI (keys are cached inside it).
_jwks_clients: dict[str, PyJWKClient] = {}


def _jwks_client(settings: Settings) -> PyJWKClient:
    uri = settings.entra_jwks_uri
    if uri not in _jwks_clients:
        _jwks_clients[uri] = PyJWKClient(uri)
    return _jwks_clients[uri]


def _valid_issuers(settings: Settings) -> set[str]:
    """Accept both v2.0 and v1.0 issuer formats for the configured tenant."""
    return {
        settings.entra_issuer,  # v2.0: .../{tenant}/v2.0
        f"https://sts.windows.net/{settings.tenant_id}/",  # v1.0
    }


def validate_entra_token(token: str, settings: Settings) -> dict:
    """Verify an Entra token against the tenant JWKS. Returns decoded claims."""
    try:
        signing_key = _jwks_client(settings).get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=ALGORITHMS,
            audience=settings.entra_audience,
            # Issuer is checked manually below to allow v1.0 and v2.0 formats.
            options={"verify_iss": False},
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid Entra token: {exc}",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    if claims.get("iss") not in _valid_issuers(settings):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Untrusted issuer: {claims.get('iss')}",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return claims


def map_entra_claims(claims: dict) -> Principal:
    """Project Entra claims onto the normalized `Principal`."""
    # App roles assigned to the user/app, plus delegated scopes (space-delimited).
    roles = list(claims.get("roles", []))
    scopes = claims.get("scp", "")
    if scopes:
        roles += scopes.split()

    return Principal(
        # `oid` is the stable per-tenant object id; fall back to `sub`.
        subject=claims.get("oid") or claims["sub"],
        email=claims.get("preferred_username") or claims.get("email"),
        name=claims.get("name"),
        roles=roles,
        auth_source="entra",
    )
