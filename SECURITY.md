# Security policy

- Keep Cloudflare and Resend credentials in platform secrets only.
- Never log passwords, session cookies, verification tokens or provider tokens.
- Scope every project and asset lookup to the authenticated user ID.
- Store only SHA-256 hashes of random session and verification tokens.
- Require CSRF tokens on browser write requests and configure exact allowed origins.
- Before production, add password recovery, session revocation UI, scheduled cleanup, audit logging, account export/deletion, and independent backup/restore tests.
- Report vulnerabilities privately to the repository owner; do not publish exploit details.
