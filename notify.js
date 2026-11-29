// Decotak — SMS / Email / OTP gateway (Netlify Function)
// Env vars (Netlify → Site configuration → Environment variables):
//   SMS:   SMSIR_API_KEY + SMSIR_LINE     (sms.ir)   OR   KAVENEGAR_API_KEY [+ KAVENEGAR_SENDER]
//   Email: RESEND_API_KEY + MAIL_FROM     (e.g. "Decotak <info@yourdomain.com>")
//   OTP:   OTP_SECRET  (any long random string)
const crypto = require('crypto');
const hits = new Map();
const J = (c, o) => ({ statusCode: c, headers: { 'content-type': 'application/json; charset=utf-8' }, body: JSON.stringify(o) });
const smsOn = () => !!((process.env.SMSIR_API_KEY && process.env.SMSIR_LINE) || process.env.KAVENEGAR_API_KEY);
const mailOn = () => !!(process.env.RESEND_API_KEY && process.env.MAIL_FROM);
const okPhone = p => /^09\d{9}$/.test(p || '');

function limited(ip) {
  const now = Date.now(), a = (hits.get(ip) || []).filter(t => now - t < 3600e3);
  a.push(now); hits.set(ip, a);
  return a.length > 30;
}
async function sendSms(to, text) {
  if (process.env.SMSIR_API_KEY && process.env.SMSIR_LINE) {
    const r = await fetch('https://api.sms.ir/v1/send/bulk', {
      method: 'POST',
      headers: { 'x-api-key': process.env.SMSIR_API_KEY, 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ lineNumber: Number(process.env.SMSIR_LINE), messageText: text, mobiles: [to] })
    });
    if (!r.ok) throw new Error('sms.ir ' + r.status);
    return;
  }
  const p = new URLSearchParams({ receptor: to, message: text });
  if (process.env.KAVENEGAR_SENDER) p.set('sender', process.env.KAVENEGAR_SENDER);
  const r = await fetch(`https://api.kavenegar.com/v1/${process.env.KAVENEGAR_API_KEY}/sms/send.json`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: p });
  if (!r.ok) throw new Error('kavenegar ' + r.status);
}
async function sendMail(to, subject, text) {
  const r = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { authorization: 'Bearer ' + process.env.RESEND_API_KEY, 'content-type': 'application/json' },
    body: JSON.stringify({ from: process.env.MAIL_FROM, to: [to], subject, text })
  });
  if (!r.ok) throw new Error('resend ' + r.status);
}
const sign = (s) => crypto.createHmac('sha256', process.env.OTP_SECRET).update(s).digest('hex');

exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') return J(405, { ok: false });
  let b; try { b = JSON.parse(event.body || '{}'); } catch { return J(400, { ok: false }); }
  const ip = (event.headers['x-nf-client-connection-ip'] || event.headers['client-ip'] || 'x');
  try {
    if (b.action === 'status') return J(200, { ok: true, sms: smsOn(), email: mailOn(), otp: !!process.env.OTP_SECRET });
    if (limited(ip)) return J(429, { ok: false, error: 'rate' });
    if (b.action === 'sms') {
      if (!smsOn()) return J(200, { ok: false, error: 'sms_not_configured' });
      if (!okPhone(b.to) || !b.text || String(b.text).length > 300) return J(400, { ok: false });
      await sendSms(b.to, String(b.text)); return J(200, { ok: true });
    }
    if (b.action === 'email') {
      if (!mailOn()) return J(200, { ok: false, error: 'email_not_configured' });
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(b.to || '') || !b.text || String(b.text).length > 2000) return J(400, { ok: false });
      await sendMail(b.to, String(b.subject || 'Decotak').slice(0, 120), String(b.text)); return J(200, { ok: true });
    }
    if (b.action === 'otp_send') {
      if (!process.env.OTP_SECRET || !smsOn()) return J(200, { ok: false, error: 'otp_not_configured' });
      if (!okPhone(b.phone)) return J(400, { ok: false });
      const code = String(crypto.randomInt(10000, 99999)), exp = Date.now() + 5 * 60e3;
      await sendSms(b.phone, `Decotak: کد ورود شما ${code}`);
      return J(200, { ok: true, token: `${exp}.${sign(`${b.phone}:${code}:${exp}`)}` });
    }
    if (b.action === 'otp_verify') {
      if (!process.env.OTP_SECRET) return J(200, { ok: false });
      const [exp, sig] = String(b.token || '').split('.');
      const good = Number(exp) > Date.now() && sig && sig === sign(`${b.phone}:${b.code}:${exp}`);
      return J(200, { ok: !!good });
    }
    return J(400, { ok: false });
  } catch (e) { return J(502, { ok: false, error: 'provider_failed' }); }
};
