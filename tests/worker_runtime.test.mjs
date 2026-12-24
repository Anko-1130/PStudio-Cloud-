import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';
import worker from '../src/index.js';

const ORIGIN = 'https://pstudio-engine.abrdns.com';
const MAIL_URL = 'https://mail.test/send';
const MIGRATIONS = new URL('../migrations/', import.meta.url);

class LocalD1Statement {
  constructor(database, sql, values = []) {
    this.database = database;
    this.sql = sql;
    this.values = values;
  }

  bind(...values) {
    return new LocalD1Statement(this.database, this.sql, values);
  }

  async first() {
    return this.database.sqlite.prepare(this.sql).get(...this.values) ?? null;
  }

  async all() {
    return { results: this.database.sqlite.prepare(this.sql).all(...this.values) };
  }

  async run() {
    const result = this.database.sqlite.prepare(this.sql).run(...this.values);
    return {
      success: true,
      meta: {
        changes: Number(result.changes ?? 0),
        last_row_id: Number(result.lastInsertRowid ?? 0),
      },
    };
  }
}

class LocalD1 {
  constructor() {
    this.sqlite = new DatabaseSync(':memory:');
    this.sqlite.exec('PRAGMA foreign_keys = ON');
    const files = readdirSync(MIGRATIONS)
      .filter((name) => /^\d+_.+\.sql$/.test(name))
      .sort();
    for (const name of files) {
      this.sqlite.exec(readFileSync(new URL(name, MIGRATIONS), 'utf8'));
    }
  }

  prepare(sql) {
    return new LocalD1Statement(this, sql);
  }

  async batch(statements) {
    this.sqlite.exec('BEGIN IMMEDIATE');
    try {
      const results = statements.map((statement) => {
        const result = this.sqlite.prepare(statement.sql).run(...statement.values);
        return {
          success: true,
          meta: {
            changes: Number(result.changes ?? 0),
            last_row_id: Number(result.lastInsertRowid ?? 0),
          },
        };
      });
      this.sqlite.exec('COMMIT');
      return results;
    } catch (error) {
      this.sqlite.exec('ROLLBACK');
      throw error;
    }
  }

  close() {
    this.sqlite.close();
  }
}

function createHarness() {
  const database = new LocalD1();
  const mailRequests = [];
  const mailState = { fail: false };
  const oauthState = {
    profile: {
      sub: 'google-runtime-subject',
      email: 'oauth-runtime@example.test',
      email_verified: true,
      name: 'OAuth Runtime User',
      picture: 'https://example.test/avatar.png',
    },
  };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (url === MAIL_URL) {
      const payload = JSON.parse(String(init?.body ?? '{}'));
      mailRequests.push(payload);
      return Response.json(mailState.fail ? { ok: false } : { ok: true });
    }
    if (url === 'https://oauth2.googleapis.com/token') {
      return Response.json({ access_token: 'google-runtime-access-token' });
    }
    if (url === 'https://openidconnect.googleapis.com/v1/userinfo') {
      return Response.json(oauthState.profile);
    }
    return originalFetch(input, init);
  };

  const env = {
    DB: database,
    ALLOWED_ORIGINS: ORIGIN,
    PUBLIC_API_ORIGIN: 'https://pstudio-cloud.test',
    GAS_MAIL_URL: MAIL_URL,
    GAS_MAIL_SECRET: 'integration-test-secret',
    GOOGLE_CLIENT_ID: 'google-runtime-client',
    GOOGLE_CLIENT_SECRET: 'google-runtime-secret',
  };

  return {
    database,
    env,
    mailRequests,
    mailState,
    oauthState,
    restore() {
      globalThis.fetch = originalFetch;
      database.close();
    },
  };
}

async function request(env, path, options = {}) {
  const method = options.method || 'GET';
  const headers = new Headers({ Origin: ORIGIN, ...(options.headers || {}) });
  let body = options.body;

  if (options.json !== undefined) {
    headers.set('Content-Type', 'application/json');
    body = JSON.stringify(options.json);
  }
  if (options.cookie) headers.set('Cookie', options.cookie);
  if (options.csrf) headers.set('X-CSRF-Token', options.csrf);

  return worker.fetch(new Request('https://pstudio-cloud.test' + path, {
    method,
    headers,
    body,
  }), env);
}

async function registerAndVerify(harness, email, password = 'test-password-123') {
  const registration = await request(harness.env, '/v1/auth/register', {
    method: 'POST',
    json: { email, password },
  });
  assert.equal(registration.status, 201, 'registration should create an unverified account');

  const mail = harness.mailRequests.at(-1);
  assert.equal(mail.to, email);
  assert.match(mail.verificationCode, /^[0-9]{8}$/);

  const verified = await request(harness.env, '/v1/auth/verify-code', {
    method: 'POST',
    json: { email, code: mail.verificationCode },
  });
  assert.equal(verified.status, 200, 'the issued verification code should be accepted');
  const payload = await verified.json();
  const cookieHeader = verified.headers.get('set-cookie') || '';
  const cookie = cookieHeader.match(/ps_session=[^;]+/)?.[0] || '';
  assert.ok(cookie, 'verification should issue an HttpOnly session cookie');
  assert.ok(payload.csrfToken, 'verification should issue a CSRF token');
  return { email, password, cookie, csrf: payload.csrfToken };
}

test('Worker runtime: registration, email verification, session, CSRF, project revisions and logout', async () => {
  const harness = createHarness();
  try {
    const email = 'runtime@example.test';
    const password = 'test-password-123';
    const registration = await request(harness.env, '/v1/auth/register', {
      method: 'POST',
      json: { email, password },
    });
    assert.equal(registration.status, 201);

    const mail = harness.mailRequests.at(-1);
    assert.equal(mail.to, email);
    assert.match(mail.verificationCode, /^[0-9]{8}$/);

    const wrongCode = mail.verificationCode === '00000000' ? '00000001' : '00000000';
    const rejectedCode = await request(harness.env, '/v1/auth/verify-code', {
      method: 'POST',
      json: { email, code: wrongCode },
    });
    assert.equal(rejectedCode.status, 400);

    const unverifiedLogin = await request(harness.env, '/v1/auth/login', {
      method: 'POST',
      json: { email, password },
    });
    assert.equal(unverifiedLogin.status, 403);
    assert.equal((await unverifiedLogin.json()).error, 'EMAIL_NOT_VERIFIED');

    const verified = await request(harness.env, '/v1/auth/verify-code', {
      method: 'POST',
      json: { email, code: mail.verificationCode },
    });
    assert.equal(verified.status, 200);
    const auth = await verified.json();
    const cookie = (verified.headers.get('set-cookie') || '').match(/ps_session=[^;]+/)?.[0] || '';
    assert.ok(cookie);
    assert.ok(auth.csrfToken);

    const me = await request(harness.env, '/v1/auth/me', { cookie });
    assert.equal(me.status, 200);
    assert.equal((await me.json()).user.email, email);

    const csrfRejected = await request(harness.env, '/v1/projects', {
      method: 'POST',
      cookie,
      json: { name: 'Game', document: { format: 'pstudio-cloud-project', version: 1 } },
    });
    assert.equal(csrfRejected.status, 403);

    const created = await request(harness.env, '/v1/projects', {
      method: 'POST',
      cookie,
      csrf: auth.csrfToken,
      json: {
        name: 'Runtime Project',
        document: {
          format: 'pstudio-cloud-project',
          version: 1,
          files: { 'main.ps': { type: 'ps', content: 'ps "hello"\n' } },
          assets: [],
          objects: [],
          environment: { preset: 'day' },
          tileMaps: [],
          active: 'main.ps',
        },
      },
    });
    assert.equal(created.status, 201);
    const project = await created.json();

    const listed = await request(harness.env, '/v1/projects', { cookie });
    assert.equal(listed.status, 200);
    assert.equal((await listed.json()).projects.length, 1);

    const loaded = await request(harness.env, '/v1/projects/' + project.id, { cookie });
    assert.equal(loaded.status, 200);
    assert.equal((await loaded.json()).document.files['main.ps'].content, 'ps "hello"\n');

    const updatedDocument = {
      format: 'pstudio-cloud-project',
      version: 1,
      files: { 'main.ps': { type: 'ps', content: 'ps "saved"\n' } },
      assets: [],
      objects: [],
      environment: { preset: 'night' },
      tileMaps: [],
      active: 'main.ps',
    };
    const update = await request(harness.env, '/v1/projects/' + project.id, {
      method: 'PUT',
      cookie,
      csrf: auth.csrfToken,
      json: { document: updatedDocument, revision: 1 },
    });
    assert.equal(update.status, 200);
    assert.equal((await update.json()).revision, 2);

    const staleUpdate = await request(harness.env, '/v1/projects/' + project.id, {
      method: 'PUT',
      cookie,
      csrf: auth.csrfToken,
      json: { document: updatedDocument, revision: 1 },
    });
    assert.equal(staleUpdate.status, 409);
    assert.equal((await staleUpdate.json()).error, 'REVISION_CONFLICT');

    const logout = await request(harness.env, '/v1/auth/logout', {
      method: 'POST',
      cookie,
      csrf: auth.csrfToken,
    });
    assert.equal(logout.status, 200);
    assert.match(logout.headers.get('set-cookie') || '', /Max-Age=0/);

    const afterLogout = await request(harness.env, '/v1/auth/me', { cookie });
    assert.equal(afterLogout.status, 401);
  } finally {
    harness.restore();
  }
});

test('Worker runtime: binary asset chunks round-trip and project ownership isolates accounts', async () => {
  const harness = createHarness();
  try {
    const owner = await registerAndVerify(harness, 'owner@example.test');
    const projectResponse = await request(harness.env, '/v1/projects', {
      method: 'POST',
      cookie: owner.cookie,
      csrf: owner.csrf,
      json: {
        name: 'Asset Project',
        document: {
          format: 'pstudio-cloud-project',
          version: 1,
          files: {},
          assets: [],
          objects: [],
          environment: { preset: 'day' },
          tileMaps: [],
          active: 'main.ps',
        },
      },
    });
    assert.equal(projectResponse.status, 201);
    const project = await projectResponse.json();

    const bytes = new TextEncoder().encode('asset');
    const assetKey = 'a' + '1'.repeat(64);
    const manifest = await request(harness.env, '/v1/projects/' + project.id + '/assets/' + assetKey, {
      method: 'PUT',
      cookie: owner.cookie,
      csrf: owner.csrf,
      json: { size: bytes.byteLength, chunkCount: 1, contentType: 'text/plain' },
    });
    assert.equal(manifest.status, 201);

    const uploaded = await request(harness.env, '/v1/projects/' + project.id + '/assets/' + assetKey + '/0', {
      method: 'PUT',
      cookie: owner.cookie,
      csrf: owner.csrf,
      headers: {
        'Content-Type': 'application/octet-stream',
        'Content-Length': String(bytes.byteLength),
      },
      body: bytes,
    });
    assert.equal(uploaded.status, 201);

    const metadata = await request(harness.env, '/v1/projects/' + project.id + '/assets/' + assetKey, {
      cookie: owner.cookie,
    });
    assert.equal(metadata.status, 200);
    assert.equal((await metadata.json()).complete, true);

    const chunk = await request(harness.env, '/v1/projects/' + project.id + '/assets/' + assetKey + '/0', {
      cookie: owner.cookie,
    });
    assert.equal(chunk.status, 200);
    assert.deepEqual(new Uint8Array(await chunk.arrayBuffer()), bytes);

    const other = await registerAndVerify(harness, 'other@example.test');
    const hiddenProject = await request(harness.env, '/v1/projects/' + project.id, {
      cookie: other.cookie,
    });
    assert.equal(hiddenProject.status, 404);

    const hiddenAsset = await request(harness.env, '/v1/projects/' + project.id + '/assets/' + assetKey, {
      cookie: other.cookie,
    });
    assert.equal(hiddenAsset.status, 404);

    const deleted = await request(harness.env, '/v1/projects/' + project.id, {
      method: 'DELETE',
      cookie: owner.cookie,
      csrf: owner.csrf,
    });
    assert.equal(deleted.status, 200);

    const cascadedAsset = await request(harness.env, '/v1/projects/' + project.id + '/assets/' + assetKey, {
      cookie: owner.cookie,
    });
    assert.equal(cascadedAsset.status, 404);
  } finally {
    harness.restore();
  }
});

test('Worker runtime: failed email delivery rolls back the pending account', async () => {
  const harness = createHarness();
  try {
    harness.mailState.fail = true;
    const response = await request(harness.env, '/v1/auth/register', {
      method: 'POST',
      json: { email: 'mail-failure@example.test', password: 'test-password-123' },
    });
    assert.equal(response.status, 503);
    assert.equal((await response.json()).error, 'EMAIL_DELIVERY_FAILED');
    const user = await harness.database.prepare('SELECT id FROM users WHERE email=?')
      .bind('mail-failure@example.test').first();
    assert.equal(user, null);
    const verification = await harness.database.prepare(
      'SELECT user_id FROM email_verification_codes'
    ).first();
    assert.equal(verification, null);
  } finally {
    harness.restore();
  }
});

test('Worker runtime: Google OAuth registration, email verification, and one-time login handoff', async () => {
  const harness = createHarness();
  try {
    const start = await request(
      harness.env,
      '/v1/auth/oauth/google?' + new URLSearchParams({ return_to: ORIGIN, intent: 'register' }),
    );
    assert.equal(start.status, 302);
    const authorization = new URL(start.headers.get('location'));
    assert.equal(authorization.origin, 'https://accounts.google.com');
    assert.equal(authorization.searchParams.get('code_challenge_method'), 'S256');
    const state = authorization.searchParams.get('state');
    assert.ok(state);

    const callback = await request(
      harness.env,
      '/v1/auth/oauth/google/callback?' + new URLSearchParams({ state, code: 'google-authorization-code' }),
    );
    assert.equal(callback.status, 302);
    const destination = new URL(callback.headers.get('location'));
    assert.equal(destination.origin, ORIGIN);
    assert.equal(destination.searchParams.get('pstudio_oauth'), 'verification_sent');
    assert.equal(destination.searchParams.get('intent'), 'register');

    const mail = harness.mailRequests.at(-1);
    assert.equal(mail.to, 'oauth-runtime@example.test');
    assert.match(mail.verificationCode, /^[0-9]{8}$/);
    const verified = await request(harness.env, '/v1/auth/verify-code', {
      method: 'POST',
      json: { email: mail.to, code: mail.verificationCode },
    });
    assert.equal(verified.status, 200);

    const loginStart = await request(
      harness.env,
      '/v1/auth/oauth/google?' + new URLSearchParams({ return_to: ORIGIN, intent: 'login' }),
    );
    assert.equal(loginStart.status, 302);
    const loginAuthorization = new URL(loginStart.headers.get('location'));
    const loginState = loginAuthorization.searchParams.get('state');
    const loginCallback = await request(
      harness.env,
      '/v1/auth/oauth/google/callback?' + new URLSearchParams({ state: loginState, code: 'google-login-code' }),
    );
    assert.equal(loginCallback.status, 302);
    const handoff = new URL(loginCallback.headers.get('location'));
    assert.equal(handoff.searchParams.get('pstudio_oauth'), 'exchange');
    const exchangeCode = new URLSearchParams(handoff.hash.slice(1)).get('pstudio_oauth_code');
    assert.ok(exchangeCode);

    const exchanged = await request(harness.env, '/v1/auth/oauth/exchange', {
      method: 'POST',
      json: { code: exchangeCode },
    });
    assert.equal(exchanged.status, 200);
    const session = await exchanged.json();
    const cookie = (exchanged.headers.get('set-cookie') || '').match(/ps_session=[^;]+/)?.[0] || '';
    assert.ok(cookie);
    assert.ok(session.csrfToken);
    const me = await request(harness.env, '/v1/auth/me', { cookie });
    assert.equal(me.status, 200);
    assert.equal((await me.json()).user.email, 'oauth-runtime@example.test');

    const replay = await request(harness.env, '/v1/auth/oauth/exchange', {
      method: 'POST',
      json: { code: exchangeCode },
    });
    assert.equal(replay.status, 401);
  } finally {
    harness.restore();
  }
});

test('Worker runtime: OAuth email-required ticket is consumed by registration completion', async () => {
  const harness = createHarness();
  try {
    harness.oauthState.profile = {
      sub: 'google-email-required-subject',
      email: 'unverified-provider@example.test',
      email_verified: false,
      name: 'OAuth Email Required',
      picture: '',
    };

    const start = await request(
      harness.env,
      '/v1/auth/oauth/google?' + new URLSearchParams({ return_to: ORIGIN, intent: 'register' }),
    );
    const authorization = new URL(start.headers.get('location'));
    const state = authorization.searchParams.get('state');
    const callback = await request(
      harness.env,
      '/v1/auth/oauth/google/callback?' + new URLSearchParams({ state, code: 'google-email-required-code' }),
    );
    assert.equal(callback.status, 302);
    const destination = new URL(callback.headers.get('location'));
    assert.equal(destination.searchParams.get('pstudio_oauth'), 'email_required');
    const ticket = destination.searchParams.get('ticket');
    assert.ok(ticket);

    const email = 'manual-oauth-email@example.test';
    const completed = await request(harness.env, '/v1/auth/oauth/complete-registration', {
      method: 'POST',
      json: { ticket, email },
    });
    assert.equal(completed.status, 201);
    assert.equal((await completed.json()).ok, true);

    const replay = await request(harness.env, '/v1/auth/oauth/complete-registration', {
      method: 'POST',
      json: { ticket, email },
    });
    assert.equal(replay.status, 401);
    assert.equal((await replay.json()).error, 'OAUTH_TICKET_INVALID');

    const mail = harness.mailRequests.at(-1);
    assert.equal(mail.to, email);
    const verified = await request(harness.env, '/v1/auth/verify-code', {
      method: 'POST',
      json: { email, code: mail.verificationCode },
    });
    assert.equal(verified.status, 200);
  } finally {
    harness.restore();
  }
});
