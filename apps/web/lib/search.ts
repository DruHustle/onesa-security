// Plain-text search over the rows a page already shows. Case- and accent-insensitive; every word must match.
function fold(value: string) {
  return value.normalize("NFKD").replace(/\p{M}/gu, "").toLowerCase();
}

export function searchQuery(raw: unknown): string {
  const value = Array.isArray(raw) ? raw[0] : raw;
  return typeof value === "string" ? value.replace(/\s+/g, " ").trim().slice(0, 100) : "";
}

export function matches(query: string, fields: (string | null | undefined)[]): boolean {
  if (!query) return true;
  const haystack = fold(fields.filter(Boolean).join(" "));
  return fold(query).split(" ").every(word => haystack.includes(word));
}
