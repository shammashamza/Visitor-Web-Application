"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createDailyReportPdf } = require("../daily-report-pdf");
const { format: formatDate, parse: parseDate } = require("../public/date-format");

test("formats and parses valid dates consistently as day/month/year", () => {
  assert.equal(formatDate("2026-11-22"), "22/11/2026");
  assert.equal(parseDate("22/11/2026"), "2026-11-22");
  assert.equal(parseDate("31/02/2026"), null);
  assert.equal(formatDate("2026-02-31"), "2026-02-31");
});

test("creates a PDF daily report with visitor details and summary", () => {
  const pdf = createDailyReportPdf({
    day: "2026-11-22",
    organization: "Example Office",
    timezone: "Asia/Qatar",
    visitors: [
      {
        day: "2026-11-22",
        name: "Visitor Example",
        qid: "12345678901",
        mob: "5550100",
        host: "Example Company",
        floor: "2",
        dept: "Reception",
        idc: "Yes",
        in_at: Date.parse("2026-11-22T06:00:00Z"),
        out_at: null,
      },
    ],
  });

  assert.ok(pdf.subarray(0, 8).toString().startsWith("%PDF-"));
  assert.ok(pdf.length > 1000);
  assert.ok(pdf.toString("latin1").endsWith("%%EOF"));
});
