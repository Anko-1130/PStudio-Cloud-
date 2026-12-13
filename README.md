# PStudio Cloud

Independent account and cloud-save API for PStudio. Runtime: Cloudflare Workers; structured project data and binary asset chunks: Cloudflare D1. This configuration does not require R2.

## Implemented API
- Email/password registration and one-hour email verification.
- PBKDF2-SHA-256 password hashing with per-user salt.
- HttpOnly secure session cookie, hashed session token, CSRF token and exact-origin allowlist.
- User-scoped project CRUD with optimistic revision checks.
- User-scoped binary asset storage in D1, split into 1,500,000-byte chunks (50 MiB maximum per asset).
- Basic D1-backed registration/login rate limits and `/health`.

## Free-plan constraints
Cloudflare's current D1 Free limits include 500 MB per database, 5 GB total D1 storage per account, 5 million rows read/day, 100,000 rows written/day, and a 2,000,000-byte maximum BLOB/row size. Asset chunking stays below the per-row limit. These are service quotas, not a promise of unlimited storage or permanent availability. The API must report quota errors without pretending a save succeeded.

## Not production-ready yet
OAuth (Google/Discord/GitHub/X), password recovery, account export/deletion UI, editor integration, local-data migration, automated backups/restore drills, and production security/load tests remain outstanding. Email verification also requires a configured email sender and verified sender domain. Do not switch PStudio to cloud-only saves until upload, read-back, offline behavior, conflict handling and recovery have been tested. Keep local data intact.

## Email sender configuration

Email verification requires a configured sender provider and verified sender domain. See [docs/EMAIL_SENDER_SETUP.md](docs/EMAIL_SENDER_SETUP.md) for the administrator checklist and credential-handling requirements. Do not create provider credentials in source control or share them in chat.

## Setup
1. Install Node.js and run `npm install`.
2. The D1 database `pstudio-db` is already provisioned; its ID is configured in `wrangler.toml`.
3. Apply schema with `npm run db:migrate:remote`.
4. Configure `RESEND_API_KEY` and `MAIL_FROM` as Worker secrets only after the sender service/domain is ready.
5. Replace the `PUBLIC_API_ORIGIN` placeholder with the deployed Worker URL and verify the exact `ALLOWED_ORIGINS`.
6. Deploy with `npm run deploy`; check `/health`.

Never commit credentials or paste them into chat. D1 supports point-in-time recovery on the Free plan, but independent backups and restore tests are still required before production use.

## Routes
- `POST /v1/auth/register` `{email,password}` (password 12–128 chars)
- `GET /v1/auth/verify?token=...`
- `POST /v1/auth/login` `{email,password}`
- `GET /v1/auth/me`
- `POST /v1/auth/logout` (CSRF required)
- `GET|POST /v1/projects`
- `GET|PUT|DELETE /v1/projects/:uuid`
- `PUT /v1/projects/:uuid/assets/:key` with JSON manifest `{size,chunkCount,contentType}`
- `PUT|GET|DELETE /v1/projects/:uuid/assets/:key/:chunkIndex` with raw binary chunk bodies (1,500,000 bytes maximum)

Authenticated write requests require `X-CSRF-Token`; browser fetch must use `credentials: 'include'`. Project documents are capped at 1.8 MB. Assets must be uploaded in chunks; the manifest reports how many chunks have been uploaded and whether the asset is complete. A 409 revision conflict must be resolved by fetching the latest copy, never by blindly retrying stale data.
