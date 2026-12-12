// CSV for spreadsheet export. Cells that a spreadsheet would run as a formula are neutralised.
export type Column<T> = {header: string; value: (row: T) => string | number | boolean | null | undefined};

function cell(value: string | number | boolean | null | undefined): string {
  let text = value === null || value === undefined ? "" : String(value);
  if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

export function toCsv<T>(rows: T[], columns: Column<T>[]): string {
  const lines = [columns.map(c => cell(c.header)).join(",")];
  for (const row of rows) lines.push(columns.map(c => cell(c.value(row))).join(","));
  // A byte-order mark lets spreadsheet apps read accents correctly.
  return "﻿" + lines.join("\r\n") + "\r\n";
}
