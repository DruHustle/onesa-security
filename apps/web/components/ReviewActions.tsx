"use client";
import {useEffect, useState} from "react";
import {useRouter} from "next/navigation";
import {ActionError, readActionFailure, unavailable, type ActionFailure} from "./ActionError";
import {announce} from "./Announcer";
import {EVIDENCE_PATTERN, MIN_NOTE, decisionDraftKey, isEvidenceRef} from "../lib/validation";

const outcomes = [
  {value: "false_positive", label: "False positive", hint: "The report is wrong for this system."},
  {value: "accepted_risk", label: "Risk accepted", hint: "Real, but your organization accepts it for now."},
  {value: "verified_resolved", label: "Resolved", hint: "Fixed, and you have independent evidence."},
] as const;

export function FindingAction({id, title, reviewed}: {id: string; title: string; reviewed: boolean}) {
  const router = useRouter();
  const [verification,setVerification] = useState("");
  const [evidence,setEvidence] = useState("");
  const [note,setNote] = useState("");
  const [failure,setFailure] = useState<ActionFailure | null>(null);
  const [busy,setBusy] = useState(false);
  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setBusy(true); setFailure(null);
    try {
      const res = await fetch(`/api/security/findings/${id}/resolve`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({verification,evidence_ref:evidence.trim(),note:note.trim()})});
      if (!res.ok) {setFailure(await readActionFailure(res, "The review could not be recorded."));return;}
      announce(`Review recorded: ${outcomes.find(o => o.value === verification)?.label ?? "outcome"} for “${title}”.`);
      setVerification("");setEvidence("");setNote("");
      router.refresh();
    } catch {setFailure(unavailable);} finally {setBusy(false);}
  }
  const ready = Boolean(verification) && isEvidenceRef(evidence.trim()) && note.trim().length >= MIN_NOTE;
  return <details className="review-form">
    <summary>{reviewed ? "Change the review" : "Record a review"}</summary>
    <form className="alert-action" onSubmit={submit}>
      <fieldset className="choice-group"><legend>Outcome</legend>
        {outcomes.map(o => <label key={o.value} className="choice"><input type="radio" name={`outcome-${id}`} value={o.value} checked={verification === o.value} onChange={() => setVerification(o.value)} required/>
          <span><strong>{o.label}</strong><small>{o.hint}</small></span></label>)}
      </fieldset>
      <label htmlFor={`evidence-${id}`}>Evidence reference</label><input id={`evidence-${id}`} value={evidence} onChange={e=>setEvidence(e.target.value)} required minLength={8} maxLength={120} pattern={EVIDENCE_PATTERN} placeholder="ticket-4411" aria-describedby={`evidence-hint-${id}`}/>
      <small id={`evidence-hint-${id}`} className="field-hint">A ticket or document ID: 8–120 letters, digits and _ . : -</small>
      <label htmlFor={`f-note-${id}`}>Note</label><input id={`f-note-${id}`} value={note} onChange={e=>setNote(e.target.value)} required minLength={MIN_NOTE} maxLength={300} placeholder="What you checked and found" aria-describedby={`note-hint-${id}`}/>
      <small id={`note-hint-${id}`} className="field-hint">At least {MIN_NOTE} characters.</small>
      <div className="button-pair start"><button disabled={busy || !ready} type="submit">{busy ? "Saving…" : "Save review"}</button></div>
      <ActionError failure={failure}/>
    </form>
  </details>;
}

export function ProposalCreator({findings, startOpen}: {findings: {id: string; title: string; severity: string}[]; startOpen: boolean}) {
  const router = useRouter();
  const [chosen,setFindingId] = useState(findings[0]?.id || "");
  // After a refresh the chosen finding may no longer be open for proposals.
  const findingId = findings.some(f => f.id === chosen) ? chosen : findings[0]?.id || "";
  const [action,setAction] = useState("configuration_hardening");
  const [summary,setSummary] = useState("");
  const [impact,setImpact] = useState("");
  const [rollback,setRollback] = useState("");
  const [busy,setBusy] = useState(false);
  const [failure,setFailure] = useState<ActionFailure | null>(null);
  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();setBusy(true);setFailure(null);
    try {
      const res = await fetch("/api/security/remediation-proposals",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({finding_id:findingId,action_type:action,action_summary:summary.trim(),impact_summary:impact.trim(),rollback_plan:rollback.trim(),dry_run:true})});
      if (!res.ok) {setFailure(await readActionFailure(res, "The plan could not be submitted."));return;}
      setSummary("");setImpact("");setRollback("");
      announce("Plan submitted. A different organization owner will approve or reject it.");
      router.refresh();
    } catch {setFailure(unavailable);} finally {setBusy(false);}
  }
  const counts = [summary, impact, rollback].map(v => v.trim().length);
  const complete = counts.every(n => n >= MIN_NOTE);
  return <section className="panel" aria-labelledby="propose-heading">
    <details className="panel-details" open={startOpen || undefined}>
      <summary><span><span className="panel-summary-title" id="propose-heading">Propose a fix plan</span><span className="panel-summary-text">Describe the change, its impact and how to undo it. Plans never run anything.</span></span></summary>
    {findings.length ? <form className="test-form" onSubmit={submit}>
      <label htmlFor="proposal-finding">Weakness to fix</label><select id="proposal-finding" value={findingId} onChange={e=>setFindingId(e.target.value)}>{findings.map(f=><option key={f.id} value={f.id}>{f.severity.toUpperCase()} · {f.title}</option>)}</select>
      <label htmlFor="proposal-action">Type of change</label><select id="proposal-action" value={action} onChange={e=>setAction(e.target.value)}><option value="patch_plan">Patch plan</option><option value="configuration_hardening">Configuration hardening</option><option value="credential_rotation">Credential rotation</option><option value="firewall_review">Firewall review</option></select>
      <label htmlFor="proposal-summary">What would change</label><textarea id="proposal-summary" minLength={MIN_NOTE} maxLength={500} rows={2} value={summary} onChange={e=>setSummary(e.target.value)} required aria-describedby="proposal-summary-hint"/>
      <small id="proposal-summary-hint" className="field-hint">{counts[0] >= MIN_NOTE ? "✓ Enough detail" : `At least ${MIN_NOTE} characters (${counts[0]} so far)`}</small>
      <label htmlFor="proposal-impact">Impact and maintenance window</label><textarea id="proposal-impact" minLength={MIN_NOTE} maxLength={500} rows={2} value={impact} onChange={e=>setImpact(e.target.value)} required aria-describedby="proposal-impact-hint"/>
      <small id="proposal-impact-hint" className="field-hint">{counts[1] >= MIN_NOTE ? "✓ Enough detail" : `At least ${MIN_NOTE} characters (${counts[1]} so far)`}</small>
      <label htmlFor="proposal-rollback">How to undo it</label><textarea id="proposal-rollback" minLength={MIN_NOTE} maxLength={500} rows={2} value={rollback} onChange={e=>setRollback(e.target.value)} required aria-describedby="proposal-rollback-hint"/>
      <small id="proposal-rollback-hint" className="field-hint">{counts[2] >= MIN_NOTE ? "✓ Enough detail" : `At least ${MIN_NOTE} characters (${counts[2]} so far)`}</small>
      <div className="button-pair start"><button disabled={busy || !findingId || !complete} type="submit">{busy ? "Submitting…" : "Submit for owner review"}</button></div>
      <ActionError failure={failure}/>
    </form> : <p className="info-text">No reported weaknesses are waiting for a plan.</p>}
    </details>
  </section>;
}

export function ProposalDecision({id,status,ownRequest}: {id:string;status:string;ownRequest:boolean}) {
  const router = useRouter();const [note,setNote] = useState("");const [busy,setBusy] = useState(false);const [failure,setFailure] = useState<ActionFailure | null>(null);
  // Keep a typed note through the multi-factor step-up, which leaves this page.
  const key = decisionDraftKey(id);
  useEffect(() => { try { const kept = sessionStorage.getItem(key); if (kept) setNote(kept); } catch { /* storage unavailable */ } }, [key]);
  function keep(value: string) { setNote(value); try { if (value) sessionStorage.setItem(key, value); else sessionStorage.removeItem(key); } catch { /* storage unavailable */ } }
  async function decide(decision:"approve"|"reject") {
    setBusy(true);setFailure(null);
    try {
      const r=await fetch(`/api/security/remediation-proposals/${id}/decision`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({decision,note:note.trim()})});
      if (!r.ok) {setFailure(await readActionFailure(r, "The decision could not be recorded."));return;}
      keep("");
      announce(decision === "approve" ? "Plan approved. Make the change outside Onesa Security as planned." : "Plan rejected. The author can propose a new plan.");
      router.refresh();
    } catch {setFailure(unavailable);} finally {setBusy(false);}
  }
  if(status!=="pending") return <small className="muted">Decision recorded. Nothing runs automatically.</small>;
  if(ownRequest) return <small className="muted">You proposed this plan, so a different organization owner must decide it.</small>;
  const ready = note.trim().length >= MIN_NOTE;
  return <div className="alert-action"><label htmlFor={`decision-${id}`}>Reason for your decision</label><input id={`decision-${id}`} value={note} onChange={e=>keep(e.target.value)} minLength={MIN_NOTE} maxLength={300} placeholder="What you checked before deciding" aria-describedby={`decision-hint-${id}`}/>
    <small id={`decision-hint-${id}`} className="field-hint">At least {MIN_NOTE} characters. Needs a multi-factor check from the last 5 minutes; your note is kept while you verify.</small>
    <div className="button-pair start"><button type="button" disabled={busy || !ready} onClick={()=>decide("approve")}>Approve plan</button><button type="button" className="secondary" disabled={busy || !ready} onClick={()=>decide("reject")}>Reject</button></div><ActionError failure={failure}/></div>;
}
