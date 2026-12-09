// Display helpers shared by server pages and client components.

// API timestamps are UTC. PostgreSQL returns an explicit offset; a value without one
// (for example from an older proxy or SQLite fixture) is still UTC, never server-local.
export function parseUtc(value: string) {
  const explicit = /(?:[zZ]|[+-]\d{2}:?\d{2})$/.test(value);
  return new Date(explicit ? value : value + "Z");
}

export function formatUtc(value: string) {
  const d = parseUtc(value);
  return Number.isNaN(d.valueOf()) ? "Unknown time"
    : d.toLocaleString("en-GB", {dateStyle: "medium", timeStyle: "short", timeZone: "UTC"}) + " UTC";
}

export function plural(count: number, singular: string, pluralForm = singular + "s") {
  return `${count.toLocaleString("en")} ${count === 1 ? singular : pluralForm}`;
}
