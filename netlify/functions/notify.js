/**
 * DecoTaaK SMS.ir template gateway
 * Netlify route: /.netlify/functions/notify
 *
 * Required Netlify environment variables:
 *   SMSIR_API_KEY       SMS.ir API key (server-side only)
 *   OTP_SECRET         Long random secret used to sign OTP challenges
 *   SMS_HOOK_SECRET    Long random secret for trusted order/admin event calls
 *   MANAGER_MOBILE     Manager phone in 09xxxxxxxxx format
 *
 * Never put these values in the browser or in Git.
 */
const crypto = require("crypto");

const TEMPLATE = Object.freeze({
  otp: 792122,
  signup: 659677,
  order_confirmed: 421284,
  ready: 604420,
  survey: 159632,
  order_new: 691928,
  low_stock: 182881
});

const OTP_TTL_MS = 5 * 60 * 1000;
const MAX_BODY_BYTES = 12 * 1024;
const hits = new Map();

const json = (statusCode, data) => ({
  statusCode,
  headers: {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store"
  },
  body: JSON.stringify(data)
});

const validMobile = value => /^09\d{9}$/.test(String(value || ""));
const clean = (value, max = 80) => String(value ?? "").trim().slice(0, max);
const getHeader = (headers, name) => {
  const key = Object.keys(headers || {}).find(k => k.toLowerCase() === name.toLowerCase());
  return key ? String(headers[key]) : "";
};

function rateLimit(key, limit, windowMs) {
  const now = Date.now();
  const recent = (hits.get(key) || []).filter(t => now - t < windowMs);
  if (recent.length >= limit) {
    hits.set(key, recent);
    return false;
  }
  recent.push(now);
  hits.set(key, recent);
  return true;
}

function signOtp(mobile, code, expiresAt) {
  return crypto
    .createHmac("sha256", process.env.OTP_SECRET)
    .update(mobile + ":" + code + ":" + expiresAt)
    .digest("hex");
}

function safeEqual(a, b) {
  const left = Buffer.from(String(a || ""));
  const right = Buffer.from(String(b || ""));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

async function sendTemplate(mobile, templateKey, values) {
  if (!process.env.SMSIR_API_KEY) throw new Error("SMSIR_NOT_CONFIGURED");

  const templateId = TEMPLATE[templateKey];
  if (!templateId) throw new Error("UNKNOWN_TEMPLATE");

  const parameters = Object.entries(values).map(([name, value]) => ({
    name,
    value: String(value)
  }));

  const response = await fetch("https://api.sms.ir/v1/send/verify", {
    method: "POST",
    headers: {
      "X-API-KEY": process.env.SMSIR_API_KEY,
      "Content-Type": "application/json",
      "Accept": "application/json"
    },
    body: JSON.stringify({ mobile, templateId, parameters })
  });

  const result = await response.json().catch(() => ({}));
  if (!response.ok || result.status === 0 || result.status === false) {
    // Do not log API keys, phone numbers, OTP values, or provider response bodies.
    console.error("SMSIR request failed", { httpStatus: response.status, templateKey });
    throw new Error("SMSIR_SEND_FAILED");
  }
  return true;
}

function requiredText(body, key, max = 80) {
  const value = clean(body[key], max);
  if (!value) throw new Error("INVALID_" + key.toUpperCase());
  return value;
}

exports.handler = async event => {
  if (event.httpMethod !== "POST") return json(405, { ok: false, error: "method_not_allowed" });

  const rawBody = event.body || "";
  if (Buffer.byteLength(rawBody, "utf8") > MAX_BODY_BYTES) {
    return json(413, { ok: false, error: "request_too_large" });
  }

  let body;
  try {
    body = JSON.parse(rawBody || "{}");
  } catch {
    return json(400, { ok: false, error: "invalid_json" });
  }

  const ip = getHeader(event.headers, "x-nf-client-connection-ip") ||
    getHeader(event.headers, "x-forwarded-for").split(",")[0].trim() || "unknown";

  try {
    if (body.action === "status") {
      return json(200, { ok: true, sms: !!process.env.SMSIR_API_KEY, otp: !!(process.env.SMSIR_API_KEY && process.env.OTP_SECRET) });
    }

    if (body.action === "otp_send") {
      const mobile = clean(body.phone, 11);
      if (!validMobile(mobile)) return json(400, { ok: false, error: "invalid_mobile" });
      if (!process.env.OTP_SECRET) return json(503, { ok: false, error: "otp_not_configured" });
      if (!rateLimit("otp-ip:" + ip, 10, 60 * 60 * 1000) ||
          !rateLimit("otp-phone:" + mobile, 4, 15 * 60 * 1000)) {
        return json(429, { ok: false, error: "rate_limit" });
      }

      const code = String(crypto.randomInt(100000, 1000000));
      const expiresAt = Date.now() + OTP_TTL_MS;
      await sendTemplate(mobile, "otp", { CODE: code });
      const token = expiresAt + "." + signOtp(mobile, code, expiresAt);
      return json(200, { ok: true, token, expiresIn: OTP_TTL_MS / 1000 });
    }

    if (body.action === "otp_verify") {
      const mobile = clean(body.phone, 11);
      const code = clean(body.code, 6);
      const [expiresText, signature] = String(body.token || "").split(".");
      const expiresAt = Number(expiresText);
      if (!validMobile(mobile) || !/^\d{6}$/.test(code) ||
          !Number.isSafeInteger(expiresAt) || expiresAt <= Date.now() ||
          expiresAt > Date.now() + OTP_TTL_MS + 30000 ||
          !process.env.OTP_SECRET || !signature) {
        return json(200, { ok: false });
      }
      if (!rateLimit("verify-ip:" + ip, 30, 15 * 60 * 1000)) {
        return json(429, { ok: false, error: "rate_limit" });
      }
      const expected = signOtp(mobile, code, expiresAt);
      return json(200, { ok: safeEqual(signature, expected) });
    }

    // Order and customer notifications are server-to-server only.
    // The browser must never receive SMS_HOOK_SECRET.
    const hookSecret = getHeader(event.headers, "x-decotaak-hook-secret");
    if (!process.env.SMS_HOOK_SECRET || !safeEqual(hookSecret, process.env.SMS_HOOK_SECRET)) {
      return json(401, { ok: false, error: "unauthorized" });
    }

    const action = clean(body.action, 32);
    let mobile;
    let values;

    switch (action) {
      case "signup":
        mobile = clean(body.phone, 11);
        values = { NAME: requiredText(body, "name", 60) };
        break;
      case "order_confirmed":
        mobile = clean(body.phone, 11);
        values = {
          NAME: requiredText(body, "name", 60),
          CODE: requiredText(body, "code", 40),
          DATE: requiredText(body, "date", 30)
        };
        break;
      case "ready":
        mobile = clean(body.phone, 11);
        values = {
          NAME: requiredText(body, "name", 60),
          CODE: requiredText(body, "code", 40)
        };
        break;
      case "survey":
        mobile = clean(body.phone, 11);
        values = { NAME: requiredText(body, "name", 60) };
        break;
      case "order_new":
      case "low_stock":
        mobile = clean(process.env.MANAGER_MOBILE, 11);
        values = { CODE: requiredText(body, "code", 40) };
        break;
      default:
        return json(400, { ok: false, error: "unknown_action" });
    }

    if (!validMobile(mobile)) return json(400, { ok: false, error: "invalid_mobile" });
    if (!rateLimit("event-ip:" + ip, 60, 60 * 60 * 1000)) {
      return json(429, { ok: false, error: "rate_limit" });
    }

    await sendTemplate(mobile, action, values);
    return json(200, { ok: true });
  } catch (error) {
    const message = String(error && error.message || "");
    if (message.startsWith("INVALID_")) return json(400, { ok: false, error: message.toLowerCase() });
    if (message === "SMSIR_NOT_CONFIGURED") return json(503, { ok: false, error: "sms_not_configured" });
    console.error("DecoTaaK notification failed", { reason: message || "unknown" });
    return json(502, { ok: false, error: "sms_provider_failed" });
  }
};
