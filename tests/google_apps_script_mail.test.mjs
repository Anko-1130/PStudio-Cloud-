import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const worker = readFileSync(new URL('../src/index.js', import.meta.url), 'utf8');
const gas = readFileSync(new URL('../google-apps-script/Code.gs', import.meta.url), 'utf8');

test('Worker email delivery uses the configured Apps Script endpoint and shared secret', () => {
  assert.ok(worker.includes('env.GAS_MAIL_URL'));
  assert.ok(worker.includes('env.GAS_MAIL_SECRET'));
  assert.ok(worker.includes('verificationUrl:link'));
  assert.equal(worker.split('https://pstudio-engine.abrdns.com/cloud-api/v1/auth/verify?token=').length - 1, 2);
  assert.ok(worker.includes("result?.error==='DAILY_QUOTA_EXCEEDED'"));
  assert.ok(!worker.includes('api.resend.com/emails'));
  assert.ok(!worker.includes('RESEND_API_KEY'));
});

test('Apps Script sender authenticates requests and only sends PStudio verification links', () => {
  assert.ok(gas.includes("getProperty('PSTUDIO_MAIL_SECRET')"));
  assert.ok(gas.includes('constantTimeEqual_'));
  assert.ok(gas.includes("url.origin !== 'https://pstudio-engine.abrdns.com'"));
  assert.ok(gas.includes("url.pathname !== '/cloud-api/v1/auth/verify'"));
  assert.ok(gas.includes('MailApp.getRemainingDailyQuota()'));
  assert.ok(gas.includes('MailApp.sendEmail({ to: to'));
  assert.ok(gas.includes("error: 'DAILY_QUOTA_EXCEEDED'"));
});
