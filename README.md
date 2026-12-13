# PStudio Cloud

Independent account and cloud-storage API for PStudio. Runtime: Cloudflare Workers; structured records: D1; binary assets: R2; verification email: Resend.

## Implemented API
- Email/password registration and one-hour email verification.
- PBKDF2-SHA-256 password hashing with per-user salt.
- HttpOnly secure session cookie, hashed session token, CSRF token and exact-origin allowlist.
- User-scoped project CRUD with optimistic revision checks.
- User-scoped R2 asset upload/download/delete (50 MiB maximum per object).
- Basic D1-backed registration/login rate limits and `/health`.

## Not production-ready yet
OAuth (Google/Discord/GitHub/X), password recovery, account export/deletion UI, editor integration, local-data migration, automated backups/restore drills, and production security/load tests remain outstanding. Do not switch PStudio to cloud-only saves until upload, read-back, offline behavior, conflict handling and recovery have been tested. Keep local data intact.

## Setup
1. Install Node.js and run `npm install`.
2. Create D1 with `npm run db:create`, then put its returned ID in `wrangler.toml`.
3. Create R2 with `npm run r2:create`.
4. Apply schema with `npm run db:migrate:remote`.
5. Add secrets using `npx wrangler secret put RESEND_API_KEY` and `npx wrangler secret put MAIL_FROM` (e.g. `PStudio <no-reply@your-verified-domain>`).
6. Set `PUBLIC_API_ORIGIN` and exact `ALLOWED_ORIGINS` in `wrangler.toml`.
7. Deploy with `npm run deploy`; check `/health`.

Resend sender-domain DNS verification is required. Never commit credentials or paste them into chat. D1/R2 quotas are not a guarantee of permanent durability; establish backups and restore tests before production use.

## Routes
- `POST /v1/auth/register` `{email,password}` (password 12–128 chars)
- `GET /v1/auth/verify?token=...`
- `POST /v1/auth/login` `{email,password}`
- `GET /v1/auth/me`
- `POST /v1/auth/logout` (CSRF required)
- `GET|POST /v1/projects`
- `GET|PUT|DELETE /v1/projects/:uuid`
- `PUT|GET|DELETE /v1/projects/:uuid/assets/:key`

Authenticated write requests require `X-CSRF-Token`; browser fetch must use `credentials: 'include'`. D1 project documents are capped at 1.8 MB; binary assets belong in R2. A 409 revision conflict must be resolved by fetching the latest copy, never by blindly retrying stale data.
