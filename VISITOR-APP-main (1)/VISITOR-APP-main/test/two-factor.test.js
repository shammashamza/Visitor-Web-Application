"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const {
  decryptSecret,
  encryptSecret,
  generateTotpQr,
  generateTotpSecret,
  matchingTotpCounter,
  totp,
  verifyTotp,
} = require("../two-factor");

test("generates valid TOTP codes and accepts the clock-skew window", () => {
  const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  assert.equal(totp(secret, 59000), "287082");
  assert.equal(verifyTotp(secret, "287082", 59000), true);
  assert.equal(verifyTotp(secret, "287082", 89000), true);
  assert.equal(verifyTotp(secret, "000000", 59000), false);
  assert.equal(verifyTotp(secret, "28708", 59000), false);
  assert.equal(matchingTotpCounter(secret, "287082", 59000), 1);
});

test("generates base32 secrets and encrypts authenticator secrets at rest", () => {
  const secret = generateTotpSecret();
  assert.match(secret, /^[A-Z2-7]{32}$/);
  const key = Buffer.alloc(32, 7);
  const encrypted = encryptSecret(secret, key);
  assert.notEqual(encrypted, secret);
  assert.equal(decryptSecret(encrypted, key), secret);
  assert.throws(() => decryptSecret(encrypted, Buffer.alloc(32, 8)));
});

test("generates a PNG QR code for an authenticator setup URI", async () => {
  const qr = await generateTotpQr(
    "otpauth://totp/Visitor%20Registration:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Visitor%20Registration",
  );
  assert.match(qr, /^data:image\/png;base64,/);
  assert.deepEqual(
    Buffer.from(qr.split(",")[1], "base64").subarray(0, 8),
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
  );
});
