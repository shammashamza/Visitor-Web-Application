"use strict";

const { jsPDF } = require("./public/vendor/jspdf.umd.min.js");
const { applyPlugin } = require("./public/vendor/jspdf.plugin.autotable.min.js");
const { format: formatDate } = require("./public/date-format");
const { displayFloor } = require("./public/floor-format");

applyPlugin(jsPDF);

const reportTime = (timestamp, timezone) =>
  timestamp
    ? new Intl.DateTimeFormat("en-GB", {
        timeZone: timezone,
        hour: "2-digit",
        minute: "2-digit",
      }).format(new Date(Number(timestamp)))
    : "";

function createDailyReportPdf({ day, organization, visitors, timezone }) {
  const doc = new jsPDF({
    orientation: "landscape",
    unit: "pt",
    format: "a4",
  });
  const formattedDay = formatDate(day);
  const title = `${organization ? organization + " - " : ""}Visitor summary for ${formattedDay}`;
  const inside = visitors.filter((visitor) => !visitor.out_at).length;
  const noId = visitors.filter((visitor) => visitor.idc !== "Yes").length;
  const titleLines = doc.splitTextToSize(title, 770);
  const summaryY = 36 + titleLines.length * 17;
  doc.setFontSize(14);
  doc.text(titleLines, 32, 36);
  doc.setFontSize(9);
  doc.text(
    `Total visitors: ${visitors.length} | Still inside: ${inside} | Checked out: ${visitors.length - inside} | ID not collected: ${noId}`,
    32,
    summaryY,
  );
  doc.autoTable({
    head: [
      [
        "Date",
        "Name",
        "QID",
        "Mobile",
        "Company",
        "Floor",
        "Department / Person",
        "ID submitted",
        "Check-in",
        "Check-out",
      ],
    ],
    body: visitors.map((visitor) => [
      formatDate(visitor.day),
      visitor.name,
      visitor.qid,
      visitor.mob,
      visitor.host,
      displayFloor(visitor.floor),
      visitor.dept,
      visitor.idc,
      reportTime(visitor.in_at, timezone),
      reportTime(visitor.out_at, timezone),
    ]),
    startY: summaryY + 14,
    margin: { left: 32, right: 32 },
    styles: { fontSize: 7.5, cellPadding: 3 },
    headStyles: { fillColor: [122, 59, 20] },
  });
  return Buffer.from(doc.output("arraybuffer"));
}

module.exports = { createDailyReportPdf };
