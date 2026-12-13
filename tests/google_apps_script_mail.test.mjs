import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const worker = readFileSync(new URL('../src/index.js', import.meta.url), 'utf8');
const gas = readFileSync(new URL('../google-apps-script/Code.gs', import.meta.url), 'utf8');

test('Worker email delivery uses the configured Apps Script endpoint and shared secret', () => {
  assert.ok(worker.includes('env.GAS_MAIL_URL'));
  assert.ok(worker.includes('env.GAS_MAIL_SECRET'));
  assert.ok(worker.includes('verificationCode:code'));
  assert.ok(worker.includes('await mail(env,email,code)'));
  assert.ok(worker.includes("result?.error==='DAILY_QUOTA_EXCEEDED'"));
  assert.ok(!worker.includes('verificationUrl:link'));
  assert.ok(!worker.includes('api.resend.com/emails'));
  assert.ok(!worker.includes('RESEND_API_KEY'));
});

test('Apps Script sender authenticates requests and only sends eight-digit PStudio codes', () => {
  assert.ok(gas.includes("getProperty('PSTUDIO_MAIL_SECRET')"));
  assert.ok(gas.includes('constantTimeEqual_'));
  assert.ok(gas.includes('payload.verificationCode'));
  assert.ok(gas.includes('verificationCode'));
  assert.ok(gas.includes("!/^\\d{8}$/.test(verificationCode)"));
  assert.ok(gas.includes(".join('\\n')"));
  assert.ok(gas.includes('PStudio | メールアドレス確認コード'));
  assert.ok(gas.includes('PStudio Account Security'));
  assert.ok(gas.includes('MailApp.getRemainingDailyQuota()'));
  assert.ok(gas.includes('MailApp.sendEmail({ to: to'));
  assert.ok(gas.includes("error: 'DAILY_QUOTA_EXCEEDED'"));
  assert.ok(!gas.includes('verificationUrl'));
});
