"use strict";

const crypto = require("node:crypto");
const QRCode = require("qrcode");

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function encodeBase32(buffer) {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits) output += BASE32[(value << (5 - bits)) & 31];
  return output;
}

function decodeBase32(text) {
  let bits = 0;
  let value = 0;
  const output = [];
  for (const char of text.toUpperCase().replace(/=+$/, "")) {
    const digit = BASE32.indexOf(char);
    if (digit < 0) throw new Error("Invalid base32 secret.");
    value = (value << 5) | digit;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      output.push((value >>> bits) & 255);
    }
  }
  return Buffer.from(output);
}

function generateTotpSecret() {
  return encodeBase32(crypto.randomBytes(20));
}

function totp(secret, time = Date.now()) {
  const counter = Math.floor(time / 30000);
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const digest = crypto
    .createHmac("sha1", decodeBase32(secret))
    .update(message)
    .digest();
  const offset = digest[digest.length - 1] & 15;
  const binary =
    ((digest[offset] & 127) << 24) |
    ((digest[offset + 1] & 255) << 16) |
    ((digest[offset + 2] & 255) << 8) |
    (digest[offset + 3] & 255);
  return String(binary % 1000000).padStart(6, "0");
}

function safeEqualText(left, right) {
  const a = Buffer.from(String(left));
  const b = Buffer.from(String(right));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function matchingTotpCounter(secret, code, time = Date.now()) {
  if (!/^\d{6}$/.test(String(code))) return null;
  const current = Math.floor(time / 30000);
  for (const offset of [0, -1, 1]) {
    const counter = current + offset;
    if (counter >= 0 && safeEqualText(totp(secret, counter * 30000), code))
      return counter;
  }
  return null;
}

function verifyTotp(secret, code, time = Date.now()) {
  return matchingTotpCounter(secret, code, time) !== null;
}

function generateTotpQr(uri) {
  return QRCode.toDataURL(uri, {
    errorCorrectionLevel: "M",
    margin: 2,
    width: 240,
  });
}

function encryptSecret(secret, key) {
  if (!Buffer.isBuffer(key) || key.length !== 32)
    throw new Error("The TOTP encryption key must be 32 bytes.");
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([
    cipher.update(secret, "utf8"),
    cipher.final(),
  ]);
  return [iv, cipher.getAuthTag(), encrypted]
    .map((part) => part.toString("base64url"))
    .join(".");
}

function decryptSecret(value, key) {
  if (!Buffer.isBuffer(key) || key.length !== 32)
    throw new Error("The TOTP encryption key must be 32 bytes.");
  const [ivText, tagText, encryptedText] = String(value).split(".");
  if (!ivText || !tagText || !encryptedText)
    throw new Error("Invalid encrypted TOTP secret.");
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(ivText, "base64url"),
  );
  decipher.setAuthTag(Buffer.from(tagText, "base64url"));
  return Buffer.concat([
    decipher.update(Buffer.from(encryptedText, "base64url")),
    decipher.final(),
  ]).toString("utf8");
}

module.exports = {
  decryptSecret,
  encryptSecret,
  generateTotpQr,
  generateTotpSecret,
  matchingTotpCounter,
  safeEqualText,
  totp,
  verifyTotp,
};
