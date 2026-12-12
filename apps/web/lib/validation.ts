// Client-side hints mirroring the Security API's pydantic constraints (services/api/app/schemas.py).
// Browsers compile `pattern` attributes with the RegExp `v` flag, where an unescaped "-"
// inside a character class is a syntax error and the whole pattern is silently ignored.
export const EVIDENCE_PATTERN = "[A-Za-z0-9_.:\\-]+";
export const MIN_NOTE = 15;

const evidence = new RegExp(`^(?:${EVIDENCE_PATTERN})$`);
export function isEvidenceRef(value: string) {
  return value.length >= 8 && value.length <= 120 && evidence.test(value);
}

// Per-tab draft of an owner's decision note, kept across the multi-factor step-up.
export function decisionDraftKey(proposalId: string) {
  return "onesa-security:decision-note:" + proposalId;
}
