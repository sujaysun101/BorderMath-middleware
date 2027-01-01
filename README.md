# BorderMath Middleware (Go API Gateway & Multi-Tenant BFF)

The Go API Gateway & Backend-for-Frontend (BFF) for the **BorderMath** global mobility platform.

## Responsibilities
- **Authentication (Microsoft Entra ID / Azure AD + Dev Hybrid Mode)**:
  - Verifies RS256 OIDC JWTs from Microsoft Entra ID (`https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys`) with automatic JWKS caching and audience/issuer checks.
  - Supports local signed HS256 dev tokens (`AUTH_MODE=dev` or `hybrid`) for frictionless local development before Azure App Registration keys are configured.
- **Multi-Tenant Isolation & RBAC**:
  - Enforces `X-Tenant-ID` workspace membership verification with short-lived in-memory caching and automatic invalidation.
  - Role hierarchy enforcement (`viewer` < `member` < `admin` < `owner`) on every API route.
- **Per-Tenant Rate Limiting**:
  - Token-bucket rate limiter scoped per tenant (`X-RateLimit-Remaining`).
- **Zero-Trust Internal Signing**:
  - Signs every downstream request to `BorderMath-backend` (Rust Compliance Engine + Python Data Service) with HMAC-SHA256 (`X-Internal-Timestamp`, `X-Internal-Signature`).
- **BFF Orchestration**:
  - `GET /api/v1/compliance/evaluate` concurrently loads itinerary, profile, and visas from the Python Data Service and evaluates them via the Rust Compliance Engine in a single call.

## Local Development
```bash
cp .env.example .env
go run ./cmd/gateway
```
Gateway listens on `http://localhost:8080`.

Run Python middleware utility tests (including `tools/rate_headers.py` standard HTTP rate-limit header formatting):

```bash
python3 -B -m unittest discover -s tests
```
