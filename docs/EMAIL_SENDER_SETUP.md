# Email sender setup

PStudio Cloud uses a transactional email provider to deliver one-time email-verification links. The Worker intentionally fails registration closed when the sender is not configured.

## Account and domain ownership

The current adapter uses Resend. Resend's Terms of Service require every account user to be at least 18 years old. An under-18 developer must not create or operate a Resend account. If PStudio is to use Resend, an eligible adult project administrator must own and manage that provider account, domain verification, API key, and billing/usage settings. Do not share the API key in chat, source code, GitHub commits, or screenshots.

Resend terms: https://resend.com/legal/terms-of-service

## Administrator checklist

1. The adult account owner signs in to Resend and adds a domain that the project owner is authorized to control.
2. In Resend's Domains page, copy the DNS records shown for that domain. Add those exact records at the authoritative DNS provider. Do not guess record names or values.
3. Wait until Resend reports the sending domain as verified.
4. Create an API key with **Sending access** only, restricted to the verified domain where supported.
5. In the Cloudflare dashboard, open **Workers & Pages → pstudio-cloud → Settings → Variables and Secrets**.
6. Add RESEND_API_KEY as a **Secret**. Add MAIL_FROM as a secret or variable containing a sender address on the verified domain, for example PStudio <no-reply@verified-domain.example>. Replace the example with the actual verified sender.
7. Redeploy the Worker, then test registration using an email address controlled by the tester. Confirm the message arrives and that the verification link completes successfully.

Resend domain verification guidance: https://resend.com/changelog/domain-verification-events  
Resend API-key permission guidance: https://resend.com/changelog/new-api-key-permissions

## Operational safeguards

- Never put provider credentials in wrangler.toml; use Worker Secrets.
- Use a domain-scoped sending-only key, not a full-access key.
- Do not use an unverified sender domain.
- Keep account recovery and sender-key rotation under the adult administrator's control.
- Registration is unavailable until both RESEND_API_KEY and MAIL_FROM are configured.
