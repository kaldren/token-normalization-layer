# Token Normalization Layer — FastAPI POC

A single protected endpoint that works the same whether the caller presents an
**Entra ID** token (internal users) or a **backend-issued** token (public users).
Both are validated the right way and projected onto one normalized identity
model (`Principal`), so endpoints just declare
`user: Principal = Depends(get_current_user)` and never care about the source —
the FastAPI equivalent of relying on a populated `ClaimsPrincipal` in .NET.

## How it works

```
                 ┌─────────────────────────────────────────────┐
Authorization:   │  get_current_user  (app/security.py)         │
Bearer <token> → │   1. peek `iss` (no verify)                  │
                 │   2. route to validator:                     │
                 │        login.microsoftonline.com → Entra     │ → Principal
                 │        <PUBLIC_ISSUER>           → backend    │   {subject,
                 │   3. full verify (sig/aud/iss/exp)           │    email, name,
                 │   4. map claims → Principal                   │    roles,
                 └─────────────────────────────────────────────┘    auth_source}
```

- **Entra tokens** — RS256, verified against the tenant JWKS (public keys), with
  audience + issuer + expiry checks. See [app/auth/entra.py](app/auth/entra.py).
- **Backend tokens** — HS256, signed with a local secret. Minted by the login
  endpoint. See [app/auth/public.py](app/auth/public.py).

## Endpoints

| Method | Path                  | Auth        | Purpose                                  |
|--------|-----------------------|-------------|------------------------------------------|
| GET    | `/health`             | none        | Liveness check                           |
| POST   | `/auth/public/login`  | none        | **Generate a backend JWT** from name+email |
| GET    | `/me`                 | bearer      | **Test auth with either JWT** → `Principal` |

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env   # then fill in TENANT_ID + ENTRA_AUDIENCE for Entra
uvicorn app.main:app --reload
```

Interactive docs: <http://localhost:8000/docs> (use the **Authorize** button to
paste either token, then call `/me`).

## Try it

### 1. Public flow (backend-issued token)

```powershell
# Get a token
$resp = Invoke-RestMethod -Uri http://localhost:8000/auth/public/login `
  -Method Post -ContentType "application/json" `
  -Body '{"name":"Jane Doe","email":"jane@example.com"}'

# Call the protected endpoint -> 200, auth_source = "public"
Invoke-RestMethod -Uri http://localhost:8000/me `
  -Headers @{ Authorization = "Bearer $($resp.access_token)" }
```

curl equivalent:

```bash
TOKEN=$(curl -s -X POST http://localhost:8000/auth/public/login \
  -H "Content-Type: application/json" \
  -d '{"name":"Jane Doe","email":"jane@example.com"}' | jq -r .access_token)

curl http://localhost:8000/me -H "Authorization: Bearer $TOKEN"
```

### 2. Entra flow (internal token)

Acquire a token for **your own API app registration**, then:

```bash
curl http://localhost:8000/me -H "Authorization: Bearer <entra-token>"
# -> 200, same JSON shape, auth_source = "entra"
```

> **Important:** the Entra token's `aud` claim must equal `ENTRA_AUDIENCE`
> (your API app's client ID or `api://...` URI). A raw Microsoft Graph token
> (`aud` = Graph) cannot be validated here by design. If validation fails, the
> `401` detail tells you whether it's an audience, issuer, or signature problem.

Both responses are the **same `Principal` shape**, differing only in
`auth_source`. That is the POC succeeding.

## Notes / not production-ready

- Public login takes name + email with **no password and no user store** — anyone
  can self-assert any identity. A real system must verify the email.
- `PUBLIC_JWT_SECRET` must be a long random value and kept secret in real use.
