"""Shared data models, including the normalized identity (`Principal`)."""

from typing import Literal

from pydantic import BaseModel, EmailStr, Field, computed_field

AuthSource = Literal["entra", "public"]
PrincipalType = Literal["internal", "external"]


class Principal(BaseModel):
    """The normalized identity that every auth source maps onto.

    Whatever the original token looked like (Entra ID or backend-issued),
    downstream code only ever sees this shape.
    """

    subject: str = Field(..., description="Stable unique id for the caller")
    email: str | None = Field(None, description="Caller's email, if present")
    name: str | None = Field(None, description="Display name, if present")
    roles: list[str] = Field(default_factory=list, description="Roles/scopes")
    auth_source: AuthSource = Field(..., description="Where the token came from")


class LoginRequest(BaseModel):
    """Public login form payload — name + email only (no password for this POC)."""

    name: str
    email: EmailStr


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = Field(..., description="Lifetime of the token in seconds")


class TokenInfo(BaseModel):
    """Debug view of the caller's current token: raw value, claims, identity."""

    token: str = Field(..., description="The raw bearer token as presented")
    claims: dict = Field(..., description="Decoded token claims (unverified)")
    principal: Principal = Field(..., description="The normalized identity")
