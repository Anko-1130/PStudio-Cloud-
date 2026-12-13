# PStudio Cloud

Independent account and cloud-save API for PStudio. Runtime: Cloudflare Workers; structured project data and binary asset chunks: Cloudflare D1. This configuration does not require R2.

## Implemented API
- Email/password registration, branded Japanese verification emails via Google Apps Script MailApp, one-hour verification links, and rate-limited verification-email resend.
- OAuth sign-in with Google, X, GitHub, and Discord using state validation, PKCE, short-lived one-time state records, provider identity linking, and a one-time browser session handoff.
- PBKDF2-SHA-256 password hashing with per-user salt.
- HttpOnly secure session cookie, hashed session token, CSRF token and exact-origin allowlist.
- User-scoped project CRUD with optimistic revision checks.
- User-scoped binary asset storage in D1, split into 1,500,000-byte chunks (50 MiB maximum per asset).
- Basic D1-backed registration/login rate limits and `/health`.

## Free-plan constraints
Cloudflare's current D1 Free limits include 500 MB per database, 5 GB total D1 storage per account, 5 million rows read/day, 100,000 rows written/day, and a 2,000,000-byte maximum BLOB/row size. Asset chunking stays below the per-row limit. These are service quotas, not a promise of unlimited storage or permanent availability. The API must report quota errors without pretending a save succeeded.

## Not production-ready yet
Password recovery, account export/deletion UI, editor integration, local-data migration, automated backups/restore drills, and production security/load tests remain outstanding. Email verification requires a configured Google Apps Script mail sender. It uses the deploying Google account's MailApp quota and is a low-volume bridge, not a high-volume transactional email provider. Do not switch PStudio to cloud-only saves until upload, read-back, offline behavior, conflict handling and recovery have been tested. Keep local data intact.

## Setup
1. Install Node.js and run `npm install`.
2. The D1 database `pstudio-db` is already provisioned; its ID is configured in `wrangler.toml`.
3. Apply schema with `npm run db:migrate:remote`.
4. Configure the Google Apps Script mail sender in `google-apps-script/Code.gs`. Deploy it as a web app executing as the deploying account, with anonymous access enabled. In Apps Script Project Settings > Script Properties, set `PSTUDIO_MAIL_SECRET` to a long random secret. Configure the Worker secrets `GAS_MAIL_URL` (the deployed `/exec` URL) and `GAS_MAIL_SECRET` (the exact same secret). Never commit or paste the secret into chat.
5. Configure provider OAuth secrets as Worker secrets: `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `X_CLIENT_ID`, `X_CLIENT_SECRET`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `DISCORD_CLIENT_ID`, and `DISCORD_CLIENT_SECRET`. Register provider callback URLs on the PStudio origin (never the `workers.dev` hostname): `https://pstudio-engine.abrdns.com/cloud-api/v1/auth/oauth/google/callback`, `https://pstudio-engine.abrdns.com/cloud-api/v1/auth/oauth/github/callback`, `https://pstudio-engine.abrdns.com/cloud-api/v1/auth/oauth/x/callback`, and `https://pstudio-engine.abrdns.com/cloud-api/v1/auth/oauth/discord/callback`. PStudio's `/cloud-api` route forwards callbacks server-to-server to the Worker.
6. Verify the exact `PUBLIC_API_ORIGIN` and `ALLOWED_ORIGINS`.
7. Deploy with `npm run deploy`; check `/health`.

Never commit credentials or paste them into chat. D1 supports point-in-time recovery on the Free plan, but independent backups and restore tests are still required before production use.

## Routes
- `POST /v1/auth/register` `{email,password}` (password 12–128 chars)
- `GET /v1/auth/verify?token=...`
- `POST /v1/auth/login` `{email,password}`
- `GET /v1/auth/oauth/{google|x|github|discord}` (start OAuth)
- `GET /v1/auth/oauth/{google|x|github|discord}/callback` (provider callback; returns a short-lived code in the app URL fragment)
- `POST /v1/auth/oauth/exchange` `{code}` (one-time, origin-bound session exchange; use through PStudio's same-origin `/cloud-api` proxy)

The browser must call Cloud through PStudio's `/cloud-api` same-origin proxy. The proxy forwards the Worker Set-Cookie response to the PStudio origin, so the session remains first-party and does not depend on third-party cookies. OAuth callback codes expire after two minutes, are stored hashed, are bound to the exact allowlisted return origin, and can be redeemed once. Session cookies use `HttpOnly`, `Secure`, and `SameSite=Lax`.
- `GET /v1/auth/providers` (returns only OAuth providers with both Worker secrets configured)
- `GET /v1/auth/me`
- `POST /v1/auth/logout` (CSRF required)
- `GET|POST /v1/projects`
- `GET|PUT|DELETE /v1/projects/:uuid`
- `PUT /v1/projects/:uuid/assets/:key` with JSON manifest `{size,chunkCount,contentType}`
- `PUT|GET|DELETE /v1/projects/:uuid/assets/:key/:chunkIndex` with raw binary chunk bodies (1,500,000 bytes maximum)

Authenticated write requests require `X-CSRF-Token`; browser fetch must use `credentials: 'include'`. Project documents are capped at 1.8 MB. Assets must be uploaded in chunks; the manifest reports how many chunks have been uploaded and whether the asset is complete. A 409 revision conflict must be resolved by fetching the latest copy, never by blindly retrying stale data.
