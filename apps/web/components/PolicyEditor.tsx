"use client";
import {useEffect, useState} from "react";
import {useRouter} from "next/navigation";
import {ActionError, readActionFailure, unavailable, type ActionFailure} from "./ActionError";
import {announce} from "./Announcer";

type Settings = {block_injection: boolean; redact_pii: boolean};

// The draft survives the multi-factor step-up, which leaves this page.
const draftKey = "onesa-security:ai-policy-draft";

export function PolicyEditor({version, current}: {version: number; current: Settings}) {
  const router = useRouter();
  const [draft, setDraft] = useState<Settings>(current);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<ActionFailure | null>(null);
  useEffect(() => {
    try {
      const kept = JSON.parse(sessionStorage.getItem(draftKey) || "null") as (Settings & {version: number}) | null;
      if (kept && kept.version === version) setDraft({block_injection: kept.block_injection, redact_pii: kept.redact_pii});
    } catch { /* storage unavailable */ }
  }, [version]);
  function change(next: Settings) {
    setDraft(next);
    try { sessionStorage.setItem(draftKey, JSON.stringify({...next, version})); } catch { /* storage unavailable */ }
  }
  const changed = draft.block_injection !== current.block_injection || draft.redact_pii !== current.redact_pii;
  async function save(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setBusy(true); setFailure(null);
    try {
      const res = await fetch("/api/security/ai/policy", {method: "PUT", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({expected_version: version, ...draft})});
      if (!res.ok) {
        setFailure(res.status === 409
          ? {message: "Someone else changed the policy first. Reload the page to see the latest settings, then try again."}
          : await readActionFailure(res, "The policy could not be saved."));
        return;
      }
      try { sessionStorage.removeItem(draftKey); } catch { /* storage unavailable */ }
      announce("Guardrail policy saved. New checks use it now.");
      router.refresh();
    } catch { setFailure(unavailable); } finally { setBusy(false); }
  }
  return <form className="policy-form" onSubmit={save} aria-labelledby="policy-edit-heading">
    <h3 id="policy-edit-heading">Change the policy</h3>
    <label className="switch-row">
      <input type="checkbox" checked={draft.block_injection} onChange={e => change({...draft, block_injection: e.target.checked})}/>
      <span><strong>Block prompt-injection patterns</strong><small>{draft.block_injection ? "Known injection phrases are stopped before a model sees them." : "Warning: known injection phrases will reach the model."}</small></span>
    </label>
    <label className="switch-row">
      <input type="checkbox" checked={draft.redact_pii} onChange={e => change({...draft, redact_pii: e.target.checked})}/>
      <span><strong>Mask email addresses</strong><small>{draft.redact_pii ? "Email addresses are replaced before a model sees them." : "Warning: email addresses will reach the model unmasked."}</small></span>
    </label>
    <p className="field-hint">Secret keys and private keys are always blocked, and agent tool requests stay blocked. Saving needs a multi-factor check from the last 5 minutes and is recorded in the audit trail.</p>
    <div className="button-pair start">
      <button type="submit" disabled={busy || !changed}>{busy ? "Saving…" : "Save policy"}</button>
      {changed && <button type="button" className="secondary" disabled={busy} onClick={() => change(current)}>Undo changes</button>}
    </div>
    <ActionError failure={failure}/>
  </form>;
}
