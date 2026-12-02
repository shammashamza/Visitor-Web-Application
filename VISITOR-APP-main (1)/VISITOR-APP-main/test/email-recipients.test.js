"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { normalizeRecipients } = require("../email-recipients");

test("normalizes comma-separated recipient addresses", () => {
  assert.equal(
    normalizeRecipients(" Admin@example.com, manager@example.com, admin@example.com "),
    "admin@example.com, manager@example.com",
  );
  assert.equal(normalizeRecipients("  "), "");
});

test("rejects malformed or oversized recipient lists", () => {
  assert.equal(normalizeRecipients("admin@example.com, invalid"), null);
  assert.equal(normalizeRecipients("admin@example.com,"), null);
  assert.equal(normalizeRecipients("a".repeat(2001)), null);
  assert.equal(normalizeRecipients(null), null);
});
