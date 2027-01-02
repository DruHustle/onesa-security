// The computers behind alerts, events and weaknesses, by the name their collector reported.
export type SystemRef = {asset_ref?: string | null; asset_label?: string | null};
export type SystemState = "reporting" | "quiet" | "replaced" | "unwatched";

/** Marks on the systems page. "replaced": the same computer reports through a newer collector entry. */
export const systemMarks: Partial<Record<SystemState, string>> = {quiet: "Quiet", replaced: "Older entry", unwatched: "No longer watched"};

/** What the page says about the order of the collectors, and about the older ones the API leaves out of a long list. */
export function collectorOrder(listed: number, anyToActOn: boolean) {
  return (anyToActOn ? "Those to replace or revoke come first." : "Newest first.") + (listed < 200 ? "" : " Older inactive ones may not be listed.");
}

/** How many computers these entries are: each time a computer is added again, it gets another entry with the same code and name. */
export function countSystems(entries: {external_ref: string; label: string}[]) {
  return new Set(entries.map(e => JSON.stringify([e.external_ref, e.label]))).size;
}

/**
 * Names the systems on one page: the reported name, or the code when there is none.
 * Names that two systems share also get the code, so two computers never read as one.
 */
export function systemNamer(all: SystemRef[]) {
  const codes = new Map<string, Set<string>>();
  for (const {asset_ref: code, asset_label: name} of all) if (code && name) codes.set(name, (codes.get(name) ?? new Set()).add(code));
  return ({asset_ref: code, asset_label: name}: SystemRef) =>
    name && code && (codes.get(name)?.size ?? 0) > 1 ? `${name} (${code})` : name || code || "";
}

export function listNames(names: string[]) {
  return new Intl.ListFormat("en-GB", {type: "conjunction"}).format(names);
}

type AlertSystems = {systems?: SystemRef[]; systems_limited?: boolean; unnamed_events?: boolean};
const unnamed = "not named in these events", partlyUnnamed = "some events name no system";

/** Every computer an alert's evidence came from, so failures spread over three servers never read as an attack on one. */
export function alertSystems(alert: AlertSystems, name: (system: SystemRef) => string) {
  if (!alert.systems) return null; // An older API does not say.
  if (!alert.systems.length) return {label: "System", names: unnamed};
  return {
    label: alert.systems.length === 1 ? "System" : `Across ${alert.systems.length}${alert.systems_limited ? " or more" : ""} systems`,
    names: listNames(alert.systems.map(name)) + (alert.unnamed_events ? ` (${partlyUnnamed})` : ""),
  };
}

/** The same for a spreadsheet: one cell for each of these alerts, without a label to say that there may be more. */
export function alertSystemsCell(all: AlertSystems[]) {
  const name = systemNamer(all.flatMap(alert => alert.systems ?? []));
  return ({systems, systems_limited, unnamed_events}: AlertSystems) => systems && (!systems.length ? unnamed
    : [...systems.map(name), ...(systems_limited ? ["and possibly more"] : []), ...(unnamed_events ? [partlyUnnamed] : [])].join("; "));
}
