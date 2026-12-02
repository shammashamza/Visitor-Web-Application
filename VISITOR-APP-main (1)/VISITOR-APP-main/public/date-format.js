"use strict";

function validIsoDate(day) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return false;
  const date = new Date(`${day}T00:00:00.000Z`);
  return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === day;
}

function formatDate(day) {
  const value = String(day ?? "");
  if (!validIsoDate(value)) return value;
  return `${value.slice(8, 10)}/${value.slice(5, 7)}/${value.slice(0, 4)}`;
}

function parseDate(value) {
  const match = /^(\d{2})\/(\d{2})\/(\d{4})$/.exec(String(value ?? "").trim());
  if (!match) return null;
  const day = `${match[3]}-${match[2]}-${match[1]}`;
  return validIsoDate(day) ? day : null;
}

const visitorDateFormat = { format: formatDate, parse: parseDate };

if (typeof module !== "undefined" && module.exports)
  module.exports = visitorDateFormat;
else window.VisitorDateFormat = visitorDateFormat;
