"use strict";

const USERNAME_PATTERN = /^[a-z0-9._-]{3,30}$/;

function normalizeUsername(value) {
  if (typeof value !== "string") return null;
  const username = value.trim().toLowerCase();
  return USERNAME_PATTERN.test(username) ? username : null;
}

module.exports = { normalizeUsername };
