"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { normalizeUsername } = require("../usernames");

test("normalizes valid usernames to the sign-in form", () => {
  assert.equal(normalizeUsername(" HH-ADMIN "), "hh-admin");
  assert.equal(normalizeUsername("Reception_01"), "reception_01");
});

test("rejects display names that cannot be used as usernames", () => {
  assert.equal(normalizeUsername("ab"), null);
  assert.equal(normalizeUsername("two words"), null);
  assert.equal(normalizeUsername("José"), null);
  assert.equal(normalizeUsername("a".repeat(31)), null);
  assert.equal(normalizeUsername(null), null);
});
