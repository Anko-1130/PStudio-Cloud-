import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { isVerificationCode } from '../src/index.js';

const source = readFileSync(new URL('../src/index.js', import.meta.url), 'utf8');
const migration = readFileSync(new URL('../migrations/0004_oauth_login_codes.sql', import.meta.url), 'utf8');

test('session cookie is first-party compatible and remains HttpOnly/Secure', () => {
  assert.match(source, /HttpOnly; Secure; SameSite=Lax/);
  assert.doesNotMatch(source, /SameSite=None/);
});

test('OAuth callback creates a hashed, short-lived one-time handoff code in the URL fragment', () => {
  assert.ok(source.includes('INSERT INTO oauth_login_codes(code_hash,user_id,return_origin,expires_at,created_at)'));
  assert.ok(source.includes('await hash(loginCode)'));
  assert.ok(source.includes('now()+120'));
  assert.ok(source.includes('#pstudio_oauth_code='));
  assert.ok(source.includes('DELETE FROM oauth_login_codes WHERE expires_at<?'));
  const callback = source.slice(source.indexOf('async function oauthCallback'), source.indexOf('export default'));
  const loginCodePath=callback.slice(callback.indexOf('const loginCode='));
  assert.ok(loginCodePath.indexOf('INSERT INTO oauth_login_codes') < loginCodePath.indexOf('DELETE FROM oauth_states'));
  assert.ok(source.includes('SELECT return_origin,intent FROM oauth_states WHERE state_hash=? AND expires_at>=?'));
  assert.ok(!source.includes("location:destination+'/?pstudio_oauth=success'"));
});

test('OAuth provider callbacks stay on the PStudio origin and same-origin proxy', () => {
  assert.ok(source.includes("const oauthRedirect=provider=>'https://pstudio-engine.abrdns.com/cloud-api/v1/auth/oauth/'+provider+'/callback'"));
  assert.ok(source.includes('redirect_uri:oauthRedirect(provider)'));
  assert.equal((source.match(/oauthRedirect\(origin,provider\)/g)||[]).length,0);
});

test('OAuth handoff exchange validates origin and consumes the code once', () => {
  assert.ok(source.includes("if(url.pathname==='/v1/auth/oauth/exchange'&&req.method==='POST')"));
  assert.ok(source.includes('row.return_origin!==origin'));
  assert.ok(source.includes('DELETE FROM oauth_login_codes WHERE code_hash=? AND return_origin=? AND expires_at>=?'));
  assert.ok(source.includes('if(!consumed.meta?.changes)'));
  assert.ok(source.includes("'set-cookie':cookie(s.token,2592000)"));
  for (const code of ['client_credentials_invalid','redirect_uri_mismatch','authorization_code_invalid','provider_rejected']) {
    assert.ok(source.includes(code), 'missing safe provider error map ' + code);
  }
});

test('OAuth handoff migration stores only a code hash and expires old codes', () => {
  assert.ok(migration.includes('code_hash TEXT PRIMARY KEY'));
  assert.ok(migration.includes('user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE'));
  assert.ok(migration.includes('expires_at INTEGER NOT NULL'));
  assert.ok(migration.includes('oauth_login_codes_expiry_idx'));
});

test('OAuth state preserves login versus registration intent', () => {
  assert.ok(source.includes("const intent=url.searchParams.get('intent')==='register'?'register':'login'"));
  assert.ok(source.includes('return_origin,intent,registration_email,expires_at,created_at'));
  assert.ok(source.includes('SELECT provider,verifier,return_origin,intent,registration_email FROM oauth_states'));
});
test('OAuth login requires an existing provider identity and never auto-registers', () => {
  const callback = source.slice(source.indexOf('async function oauthCallback'), source.indexOf('export default'));
  assert.ok(callback.includes("if(row.intent==='login')"));
  assert.ok(callback.includes("if(!userId)throw Error('OAUTH_ACCOUNT_NOT_FOUND')"));
  assert.ok(callback.includes("if(!linked||!String(linked.email||'').endsWith('@oauth.pstudio.invalid'))throw Error('OAUTH_ACCOUNT_EXISTS')"));
  assert.ok(callback.includes("if(existing&&existing.id!==userId)throw Error('OAUTH_EMAIL_EXISTS')"));
});

test('OAuth completion redirects preserve the selected account mode', () => {
  assert.ok(source.includes("pstudio_oauth=exchange&intent='+encodeURIComponent(row.intent||'login')"));
  assert.ok(source.includes("SELECT return_origin,intent FROM oauth_states WHERE state_hash=?"));
  assert.ok(source.includes("&intent='+encodeURIComponent(intent)+'&oauth_error='+reason"));
});

test('OAuth callback failure preserves mode and safely defaults invalid state', () => {
  assert.ok(source.includes("encodeURIComponent(row?.intent||'login')+'&oauth_error='+reason"));
  assert.ok(source.includes("encodeURIComponent(intent)+'&oauth_error='+reason"));
});

test('OAuth registration requires a user-supplied email and stores it with the short-lived state', () => {
  assert.ok(source.includes("intent==='register'?String(url.searchParams.get('email')||'').trim().toLowerCase():''"));
  assert.ok(source.includes('registration_email,expires_at,created_at'));
  assert.ok(source.includes('SELECT provider,verifier,return_origin,intent,registration_email FROM oauth_states'));
});

test('OAuth registration creates an unverified account and sends an eight-digit verification code', () => {
  const callback = source.slice(source.indexOf('async function oauthCallback'), source.indexOf('export default'));
  assert.ok(callback.includes("email_verified,plan,created_at,updated_at) VALUES(?,?,?,?,0,'free',?,?)"));
  assert.ok(callback.includes('await issueVerificationCode(env,userId,registrationEmail)'));
  assert.ok(callback.includes("pstudio_oauth=verification_sent"));
  assert.ok(!callback.includes("email_verified,plan,created_at,updated_at) VALUES(?,?,?,?,1,'free',?,?)"));
});

test('OAuth login refuses unverified or synthetic legacy email accounts', () => {
  const callback = source.slice(source.indexOf('async function oauthCallback'), source.indexOf('export default'));
  assert.ok(callback.includes("if(String(linked.email||'').endsWith('@oauth.pstudio.invalid'))throw Error('OAUTH_EMAIL_REQUIRED')"));
  assert.ok(callback.includes("if(!linked.email_verified)throw Error('OAUTH_EMAIL_NOT_VERIFIED')"));
});


test('email verification accepts exactly eight ASCII digits', () => {
  assert.equal(isVerificationCode('12345678'), true);
  assert.equal(isVerificationCode('00000000'), true);
  for (const value of ['1234567', '123456789', '1234abcd', '１２３４５６７８', '', '12345678x']) {
    assert.equal(isVerificationCode(value), false, 'unexpectedly accepted ' + JSON.stringify(value));
  }
});


test('OAuth registration relies on the users.email unique constraint, not a preflight email SELECT', () => {
  const callback = source.slice(source.indexOf('async function oauthCallback'), source.indexOf('export default'));
  assert.ok(!callback.includes("stage='OAUTH_EMAIL_CHECK'"));
  assert.ok(!callback.includes("SELECT id FROM users WHERE email=? LIMIT 1"));
  assert.ok(callback.includes("stage='OAUTH_ACCOUNT_BATCH'"));
  assert.ok(callback.includes("throw new Error('OAUTH_EMAIL_EXISTS')"));
});
