import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pbkdf2Sync } from 'node:crypto';
import { passHash } from '../src/index.js';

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
    "await issueVerificationCode(env,id,email)",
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

test('email verification uses hashed eight-digit codes with a ten-minute expiry and one-time consumption', () => {
  assert.ok(source.includes('email_verification_codes(user_id,code_hash,attempts,expires_at,created_at,last_sent_at)'));
  assert.ok(source.includes('await hash(code)'));
  assert.ok(source.includes('constantTimeEqual(row.code_hash,await hash(code))'));
  assert.ok(source.includes('while(value>=4200000000)'));
  assert.ok(source.includes('env.DB.batch([env.DB.prepare(\'DELETE FROM email_verification_codes'));
  assert.ok(source.includes('created+600'));
  assert.ok(source.includes('!isVerificationCode(code)'));
  assert.ok(source.includes("DELETE FROM email_verification_codes WHERE user_id=? AND code_hash=? AND expires_at>=? AND attempts<=5"));
  assert.ok(source.includes("UPDATE email_verification_codes SET attempts=attempts+1"));
  assert.ok(source.includes("DELETE FROM email_verification_codes WHERE user_id=?"));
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



test('verification codes are sent through the branded mail gateway and never expose a verification URL', () => {
  assert.ok(source.includes('verificationCode:code'));
  assert.ok(source.includes("name: 'PStudio Account'")===false);
  assert.ok(source.includes('await mail(env,email,code)'));
  assert.ok(!source.includes('verificationUrl:link'));
});

test('verification endpoint creates a session after successful code validation', () => {
  const start=source.indexOf("if(url.pathname==='/v1/auth/verify-code'&&req.method==='POST')");
  const end=source.indexOf("if(url.pathname==='/v1/auth/verify'&&req.method==='GET')",start);
  const route=source.slice(start,end);
  assert.ok(route.includes("await limit(env,'verify-code:'+email,10,600)"));
  assert.ok(route.includes('email_verified=1'));
  assert.ok(route.includes("await session(user.id,env)"));
  assert.ok(route.includes("'set-cookie':cookie(createdSession.token,2592000)"));
  assert.ok(route.includes('INVALID_OR_EXPIRED_CODE'));
});

test('verification mail sends an eight-digit code and does not use a clickable verification link', () => {
  const gas=readFileSync(new URL('../google-apps-script/Code.gs',import.meta.url),'utf8');
  assert.ok(gas.includes('payload.verificationCode'));
  assert.ok(gas.includes("!/^\\d{8}$/.test(verificationCode)"));
  assert.ok(gas.includes('PStudio | メールアドレス確認コード'));
  assert.ok(gas.includes('PStudio Account Security'));
  assert.ok(!gas.includes('verificationUrl'));
});

test('password hashing stays at the Cloudflare production PBKDF2 ceiling and matches the standard vector', async () => {
  const password = 'PStudio-Example-Password-2026';
  const salt = '00112233445566778899aabbccddeeff';
  const actual = await passHash(password, salt);
  const expected = pbkdf2Sync(password, Buffer.from(salt, 'hex'), 100_000, 32, 'sha256').toString('hex');
  assert.equal(actual.salt, salt);
  assert.equal(actual.hash, expected);
  assert.equal(actual.hash.length, 64);
  assert.ok(source.includes('const CLOUDFLARE_PBKDF2_MAX_ITERATIONS = 100_000;'));
  assert.ok(source.includes('const PASSWORD_HASH_ITERATIONS = 100_000;'));
  assert.ok(source.includes('iterations:PASSWORD_HASH_ITERATIONS'));
  assert.ok(source.includes('PASSWORD_HASH_ITERATIONS>CLOUDFLARE_PBKDF2_MAX_ITERATIONS'));
  assert.ok(!source.includes('nodePbkdf2'));
  assert.ok(!source.includes('310000'));
});

test('password hash generation is deterministic for a supplied salt and changes with the password', async () => {
  const salt = 'ffeeddccbbaa99887766554433221100';
  const first = await passHash('first-secure-password', salt);
  const same = await passHash('first-secure-password', salt);
  const different = await passHash('second-secure-password', salt);
  assert.equal(first.hash, same.hash);
  assert.notEqual(first.hash, different.hash);
});

test('OAuth registration never invokes password hashing for credentials the user does not possess', () => {
  assert.ok(source.includes('const oauthPasswordPlaceholder=()=>({salt:hex(bytes(16)),hash:hex(bytes(32))});'));
  const oauthStart = source.indexOf('async function oauthCallback');
  const oauthEnd = source.indexOf('export default', oauthStart);
  assert.ok(oauthStart >= 0 && oauthEnd > oauthStart);
  assert.ok(!source.slice(oauthStart, oauthEnd).includes('passHash('));
  const completionStart = source.indexOf("if(url.pathname==='/v1/auth/oauth/complete-registration'");
  const completionEnd = source.indexOf("if(url.pathname==='/v1/auth/register'", completionStart);
  assert.ok(completionStart >= 0 && completionEnd > completionStart);
  assert.ok(!source.slice(completionStart, completionEnd).includes('passHash('));
  assert.ok(source.includes('await passHash(password)'));
});


test('OAuth callback failures expose a safe stage code instead of masking every exception as database_error', () => {
  assert.ok(source.includes("let stage='OAUTH_STATE_LOOKUP';try{"));
  for (const stage of ['OAUTH_TOKEN_EXCHANGE','OAUTH_PROFILE_LOOKUP','OAUTH_IDENTITY_LOOKUP','OAUTH_ACCOUNT_BATCH','OAUTH_EMAIL_SEND','OAUTH_LOGIN_CODE_WRITE']) {
    assert.ok(source.includes("stage='"+stage+"'"), 'missing OAuth diagnostic stage: '+stage);
  }
  assert.ok(source.includes("const stageFailure=message.match(/^OAUTH_STAGE:([A-Z_]+)$/)"));
  assert.ok(source.includes("('diagnostic_'+stageFailure[1].toLowerCase())"));
  assert.ok(source.includes("OAuth callback failed at '+stage"));
});
