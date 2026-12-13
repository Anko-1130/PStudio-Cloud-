import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const source = readFileSync(new URL('../src/index.js', import.meta.url), 'utf8');

test('email registration validates input, rate-limits attempts, and stores an unverified account', () => {
  const start = source.indexOf("if(url.pathname==='/v1/auth/register'&&req.method==='POST')");
  const end = source.indexOf("if(url.pathname==='/v1/auth/resend-verification'", start);
  const route = source.slice(start, end);
  for (const marker of [
    "if(!emailOk(email)||email.length>254)",
    "if(password.length<10||password.length>128)",
    "await limit(env,'register:'+email,4,3600)",
    "SELECT id FROM users WHERE email=?",
    "email_verified,plan,created_at,updated_at) VALUES(?,?,?, ?,0,'free',?,?)",
    "await mail(env,email,",
    "REGISTER_DATABASE_WRITE",
    "REGISTER_EMAIL_SEND"
  ]) assert.ok(route.includes(marker), 'missing registration guard: ' + marker);
});

test('password login requires a verified email and issues a secure session cookie', () => {
  const start = source.indexOf("if(url.pathname==='/v1/auth/login'&&req.method==='POST')");
  const end = source.indexOf("if(url.pathname==='/v1/auth/logout'", start);
  const route = source.slice(start, end);
  assert.ok(route.includes("if(!u.email_verified)return out({error:'EMAIL_NOT_VERIFIED'},403,ch)"));
  assert.ok(route.includes("if(p.hash!==u.password_hash)return out({error:'INVALID_CREDENTIALS'},401,ch)"));
  assert.ok(route.includes("'set-cookie':cookie(s.token,2592000)"));
});

test('logout validates CSRF for an active session and clears the cookie', () => {
  const start = source.indexOf("if(url.pathname==='/v1/auth/logout'&&req.method==='POST')");
  const end = source.indexOf("const u=await userFor(req,env);if(!u)return out({error:'AUTHENTICATION_REQUIRED'", start);
  const route = source.slice(start, end);
  assert.ok(route.includes("X-CSRF-Token"));
  assert.ok(route.includes("DELETE FROM sessions WHERE token_hash=?"));
  assert.ok(route.includes("'set-cookie':clearCookie"));
});

test('session lookup checks expiry and only accepts verified accounts', () => {
  assert.ok(source.includes("row.expires_at>=now()&&row.email_verified"));
  assert.ok(source.includes("WHERE s.token_hash=?"));
  assert.ok(source.includes("await hash(raw)"));
});

test('email verification tokens are hashed and expire after one hour', () => {
  assert.ok(source.includes("await hash(token),created+3600,created"));
  assert.ok(source.includes("WHERE token_hash=? AND expires_at>=?"));
  assert.ok(source.includes("DELETE FROM email_verifications WHERE user_id=?"));
});

test('verification resend is rate-limited and does not disclose account existence', () => {
  const start = source.indexOf("if(url.pathname==='/v1/auth/resend-verification'&&req.method==='POST')");
  const end = source.indexOf("if(url.pathname==='/v1/auth/verify'", start);
  const route = source.slice(start, end);
  assert.ok(route.includes("await limit(env,'resend-verification:'+email,3,3600)"));
  assert.ok(route.includes("If the account needs verification"));
  assert.ok(route.includes("email_verified"));
});


test('malformed or non-object JSON is rejected as a client error', () => {
  assert.ok(source.includes("catch(_){throw Error('INVALID_JSON');}"));
  assert.ok(source.includes("if(!value||typeof value!=='object'||Array.isArray(value))throw Error('INVALID_JSON');"));
  assert.ok(source.includes("m==='INVALID_JSON'?400"));
});

test('concurrent duplicate email registration returns ACCOUNT_EXISTS instead of an internal error', () => {
  assert.ok(source.includes("/UNIQUE constraint failed: users\\.email/i.test(String(e?.message||''))"));
  assert.ok(source.includes("return out({error:'ACCOUNT_EXISTS'},409,ch)"));
});

test('Cloud projects and binary assets have server-enforced account quotas', () => {
  assert.ok(source.includes('CLOUD_ASSET_ACCOUNT_LIMIT=180*1024*1024'));
  assert.ok(source.includes('CLOUD_PROJECT_ACCOUNT_LIMIT=20'));
  assert.ok(source.includes("SELECT COUNT(*) AS total FROM projects WHERE user_id=?"));
  assert.ok(source.includes("PROJECT_LIMIT_REACHED"));
  assert.ok(source.includes("SELECT COALESCE(SUM(total_size),0) AS bytes FROM cloud_assets WHERE user_id=?"));
  assert.ok(source.includes("CLOUD_STORAGE_LIMIT"));
  assert.ok(source.includes('used-replacing+size>CLOUD_ASSET_ACCOUNT_LIMIT'));
});

test('asset manifests and chunks are size-bounded and upload-rate-limited per account', () => {
  const manifest = "if(!indexText&&req.method==='PUT')";
  const chunk = "if(req.method==='PUT'){const expected=i===asset.chunk_count-1";
  const manifestStart = source.indexOf(manifest);
  const chunkStart = source.indexOf(chunk);
  assert.ok(manifestStart >= 0 && chunkStart > manifestStart);
  const route = source.slice(manifestStart, chunkStart + 700);
  assert.ok(route.includes("limit(env,'asset-manifest:'+u.id,120,60)"));
  assert.ok(route.includes("limit(env,'asset-chunk:'+u.id,300,60)"));
  assert.ok(route.includes("declared!==expected"));
  assert.ok(route.indexOf('declared!==expected') < route.indexOf('req.arrayBuffer()'));
});


test('OAuth registration can proceed without a pre-entered email and uses a short-lived one-time email completion ticket', () => {
  assert.ok(source.includes("if(intent==='register'&&registrationEmail&&(!emailOk(registrationEmail)||registrationEmail.length>254))"));
  assert.ok(source.includes("INSERT INTO oauth_registration_tickets(ticket_hash,provider,subject,display_name,avatar_url,return_origin,expires_at,created_at)"));
  assert.ok(source.includes("/v1/auth/oauth/complete-registration"));
  assert.ok(source.includes("await hash(ticket)"));
  assert.ok(source.includes("row.return_origin!==origin"));
  assert.ok(source.includes("DELETE FROM oauth_registration_tickets WHERE ticket_hash=?"));
});
