"""Application configuration, loaded from environment / .env file."""
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # ---- Entra ID (internal users) ----
    tenant_id: str = "00000000-0000-0000-0000-000000000000"
    entra_audience: str = "api://your-api-app-id"

    # ---- Public users (backend-issued JWT) ----
    public_jwt_secret: str = "change-me-to-a-long-random-secret"
    public_issuer: str = "token-normalization-poc"
    public_audience: str = "token-normalization-poc-api"
    public_token_ttl_min: int = 60

    @property
    def entra_issuer(self) -> str:
        """Expected `iss` for v2.0 tokens from this tenant."""
        return f"https://login.microsoftonline.com/{self.tenant_id}/v2.0"

    @property
    def entra_jwks_uri(self) -> str:
        return (
            f"https://login.microsoftonline.com/{self.tenant_id}"
            "/discovery/v2.0/keys"
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()
