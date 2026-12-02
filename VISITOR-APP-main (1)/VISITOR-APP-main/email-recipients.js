"use strict";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MAX_RECIPIENTS_LENGTH = 2000;

function normalizeRecipients(value) {
  if (typeof value !== "string" || value.length > MAX_RECIPIENTS_LENGTH)
    return null;
  const input = value.trim();
  if (!input) return "";
  const addresses = input.split(",").map((address) => address.trim());
  if (
    addresses.some(
      (address) =>
        !address || address.length > 254 || !EMAIL_RE.test(address),
    )
  )
    return null;
  return [...new Set(addresses.map((address) => address.toLowerCase()))].join(
    ", ",
  );
}

module.exports = { normalizeRecipients };
