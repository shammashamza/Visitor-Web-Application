"use strict";

(function () {
  const displayFloor = (floor) =>
    String(floor ?? "").replace(/^floor\s+/i, "");

  if (typeof module !== "undefined" && module.exports)
    module.exports = { displayFloor };
  else window.VisitorFloorFormat = { display: displayFloor };
})();
