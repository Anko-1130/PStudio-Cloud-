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
    const verificationCode = String(payload.verificationCode || '').trim();
    if (!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(to) || to.length > 254) {
      return json_({ ok: false, error: 'INVALID_RECIPIENT' });
    }
    if (!/^\\d{8}$/.test(verificationCode)) {
      return json_({ ok: false, error: 'INVALID_VERIFICATION_CODE' });
    }

    if (MailApp.getRemainingDailyQuota() < 1) {
      return json_({ ok: false, error: 'DAILY_QUOTA_EXCEEDED' });
    }

    const subject = 'PStudio | メールアドレス確認コード';
    const body = [
      'PStudioへのご登録ありがとうございます。',
      '',
      '以下の8桁の認証コードを、PStudioの新規登録画面に入力してください。',
      '',
      verificationCode,
      '',
      'このコードは10分間有効で、一度だけ使用できます。',
      '第三者には共有しないでください。',
      '心当たりがない場合は、このメールを破棄してください。'
    ].join('\\n');
    const htmlBody = '<!doctype html><html lang="ja"><meta charset="utf-8">' +
      '<meta name="viewport" content="width=device-width">' +
      '<body style="margin:0;background:#f3f5f9;color:#172033;font-family:Arial,sans-serif;padding:32px 16px">' +
      '<main style="max-width:520px;margin:auto;background:#fff;border:1px solid #e2e6ef;border-radius:16px;padding:32px">' +
      '<p style="font-size:12px;letter-spacing:3px;color:#64748b">PSTUDIO ACCOUNT</p>' +
      '<h1 style="font-size:24px">メールアドレスを確認してください</h1>' +
      '<p style="line-height:1.8;color:#475569">PStudioへのご登録ありがとうございます。次の8桁の認証コードを、PStudioの新規登録画面に入力してください。</p>' +
      '<div style="margin:28px 0;padding:22px;background:#f1f5f9;border-radius:12px;text-align:center;font-size:32px;font-weight:700;letter-spacing:8px;color:#111827;font-variant-numeric:tabular-nums">' + verificationCode + '</div>' +
      '<p style="font-size:13px;line-height:1.8;color:#64748b">このコードは10分間有効で、一度だけ使用できます。第三者には共有しないでください。心当たりがない場合は、このメールを破棄してください。</p>' +
      '<hr style="border:0;border-top:1px solid #e2e8f0;margin:28px 0">' +
      '<p style="font-size:12px;color:#94a3b8">PStudio Account Security</p>' +
      '</main></body></html>';

    MailApp.sendEmail({ to: to, subject: subject, body: body, htmlBody: htmlBody, name: 'PStudio Account' });
    return json_({ ok: true });
  } catch (err) {
    console.error('PStudio mail sender failed: ' + String(err && err.message || err));
    return json_({ ok: false, error: 'SEND_FAILED' });
  }
}
