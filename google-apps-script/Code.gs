/** PStudio Cloud email sender. Deploy as a web app executing as the owner. */
function json_(value) {
  return ContentService.createTextOutput(JSON.stringify(value))
    .setMimeType(ContentService.MimeType.JSON);
}

function constantTimeEqual_(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function doPost(e) {
  try {
    const expected = PropertiesService.getScriptProperties().getProperty('PSTUDIO_MAIL_SECRET') || '';
    const payload = JSON.parse((e && e.postData && e.postData.contents) || '{}');
    if (expected.length < 32 || !constantTimeEqual_(String(payload.secret || ''), expected)) {
      return json_({ ok: false, error: 'UNAUTHORIZED' });
    }

    const to = String(payload.to || '').trim();
    const verificationUrl = String(payload.verificationUrl || '');
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(to) || to.length > 254) {
      return json_({ ok: false, error: 'INVALID_RECIPIENT' });
    }

    const url = new URL(verificationUrl);
    if (url.origin !== 'https://pstudio-engine.abrdns.com' ||
        url.pathname !== '/cloud-api/v1/auth/verify' ||
        !/^[A-Za-z0-9_-]{32,100}$/.test(url.searchParams.get('token') || '')) {
      return json_({ ok: false, error: 'INVALID_VERIFICATION_URL' });
    }

    if (MailApp.getRemainingDailyQuota() < 1) {
      return json_({ ok: false, error: 'DAILY_QUOTA_EXCEEDED' });
    }

    const subject = 'PStudio メールアドレスの確認';
    const body = [
      'PStudioへのご登録ありがとうございます。',
      '次のリンクを開いてメールアドレスを確認してください。',
      '',
      verificationUrl,
      '',
      'このリンクは1時間で期限切れになります。',
      '心当たりがない場合は、このメールを破棄してください。'
    ].join('\\n');
    const htmlBody = '<!doctype html><html lang="ja"><meta charset="utf-8">' +
      '<meta name="viewport" content="width=device-width">' +
      '<body style="margin:0;background:#0b0d12;color:#eef0f6;font-family:Arial,sans-serif;padding:32px 16px">' +
      '<main style="max-width:520px;margin:auto;background:#151923;border:1px solid #2a3140;border-radius:16px;padding:32px">' +
      '<p style="font-size:12px;letter-spacing:3px;color:#9ca8bf">PSTUDIO ACCOUNT</p>' +
      '<h1 style="font-size:24px">メールアドレスを確認してください</h1>' +
      '<p style="line-height:1.8;color:#c5cada">PStudioへのご登録ありがとうございます。アカウントを有効にするには、次のボタンからメールアドレスを確認してください。</p>' +
      '<p style="margin:28px 0"><a href="' + verificationUrl + '" style="display:inline-block;background:#e8edf7;color:#111827;text-decoration:none;font-weight:700;padding:13px 22px;border-radius:9px">メールアドレスを確認</a></p>' +
      '<p style="font-size:13px;line-height:1.7;color:#a5aec0">このリンクは1時間で期限切れになります。心当たりがない場合は、このメールを破棄してください。</p>' +
      '</main></body></html>';

    MailApp.sendEmail({ to: to, subject: subject, body: body, htmlBody: htmlBody, name: 'PStudio' });
    return json_({ ok: true });
  } catch (err) {
    console.error('PStudio mail sender failed: ' + String(err && err.message || err));
    return json_({ ok: false, error: 'SEND_FAILED' });
  }
}
