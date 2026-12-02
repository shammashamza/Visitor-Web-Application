"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { displayFloor } = require("../public/floor-format");

test("removes the duplicate floor prefix from displayed names", () => {
  assert.equal(displayFloor("FLOOR 1"), "1");
  assert.equal(displayFloor("floor 5"), "5");
  assert.equal(displayFloor("Mezzanine"), "Mezzanine");
  assert.equal(displayFloor(null), "");
});
