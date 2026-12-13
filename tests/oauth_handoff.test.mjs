import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const source = readFileSync(new URL('../src/index.js', import.meta.url), 'utf8');
const migration = readFileSync(new URL('../migrations/0004_oauth_login_codes.sql', import.meta.url), 'utf8');

test('session cookie is first-party compatible and remains HttpOnly/Secure', () => {
  assert.match(source, /HttpOnly; Secure; SameSite=Lax/);
  assert.doesNotMatch(source, /SameSite=None/);
});

test('OAuth callback creates a hashed, short-lived one-time handoff code in the URL fragment', () => {
  assert.match(source, /INSERT INTO oauth_login_codes\(code_hash,user_id,return_origin,expires_at,created_at\)/);
  assert.match(source, /await hash\(loginCode\)/);
  assert.match(source, /now\(\)\+120/);
  assert.match(source, /#pstudio_oauth_code=/);
  assert.doesNotMatch(source, /pstudio_oauth=success[^\n]*set-cookie/);
});

test('OAuth handoff exchange validates origin and consumes the code once', () => {
  assert.match(source, /url\.pathname===\'\/v1\/auth\/oauth\/exchange\'&&req\.method===\'POST\'/);
  assert.match(source, /row\.return_origin!==origin/);
  assert.match(source, /DELETE FROM oauth_login_codes WHERE code_hash=\? AND return_origin=\? AND expires_at>=\?/);
  assert.match(source, /if\(!consumed\.meta\?\.changes\)/);
  assert.match(source, /set-cookie\':cookie\(s\.token,2592000\)/);
});

test('OAuth handoff migration stores only a code hash and expires old codes', () => {
  assert.match(migration, /code_hash TEXT PRIMARY KEY/);
  assert.match(migration, /user_id TEXT NOT NULL REFERENCES users\(id\) ON DELETE CASCADE/);
  assert.match(migration, /expires_at INTEGER NOT NULL/);
  assert.match(migration, /oauth_login_codes_expiry_idx/);
});
