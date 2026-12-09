"use client";
import {useState} from "react";
import {useRouter} from "next/navigation";
import {ActionError, readActionFailure, unavailable, type ActionFailure} from "./ActionError";
import {EVIDENCE_PATTERN, MIN_NOTE} from "../lib/validation";


export function FindingAction({id, reviewed}: {id: string; reviewed: boolean}) {
  const router = useRouter();
  const [verification,setVerification] = useState("false_positive");
  const [evidence,setEvidence] = useState("");
  const [note,setNote] = useState("");
  const [failure,setFailure] = useState<ActionFailure | null>(null);
  const [busy,setBusy] = useState(false);
  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setBusy(true); setFailure(null);
    try {
      const res = await fetch(`/api/security/findings/${id}/resolve`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({verification,evidence_ref:evidence.trim(),note:note.trim()})});
      if (!res.ok) {setFailure(await readActionFailure(res, "The review could not be recorded."));return;}
      router.refresh();setEvidence("");setNote("");
    } catch {setFailure(unavailable);} finally {setBusy(false);}
  }
  return <form className="alert-action" onSubmit={submit}>
    <label htmlFor={`review-${id}`} className="micro">{reviewed ? "Update analyst review" : "Analyst review"}</label><select id={`review-${id}`} value={verification} onChange={e=>setVerification(e.target.value)}>
      <option value="false_positive">False positive</option><option value="accepted_risk">Risk accepted (requires organizational review)</option><option value="verified_resolved">Resolved — independent evidence required</option>
    </select>
    <label htmlFor={`evidence-${id}`} className="micro">Evidence reference</label><input id={`evidence-${id}`} value={evidence} onChange={e=>setEvidence(e.target.value)} required minLength={8} maxLength={120} pattern={EVIDENCE_PATTERN} placeholder="approved-review-0001" aria-describedby={`evidence-hint-${id}`}/>
    <small id={`evidence-hint-${id}`} className="field-hint">8–120 characters: letters, digits and _ . : -</small>
    <label htmlFor={`f-note-${id}`} className="micro">Review note</label><input id={`f-note-${id}`} value={note} onChange={e=>setNote(e.target.value)} required minLength={MIN_NOTE} maxLength={300} placeholder="Describe verified evidence" aria-describedby={`note-hint-${id}`}/>
    <small id={`note-hint-${id}`} className="field-hint">At least {MIN_NOTE} characters.</small>
    <div className="button-pair"><button disabled={busy || evidence.trim().length < 8 || note.trim().length < MIN_NOTE} type="submit">{busy ? "Saving…" : "Record review"}</button></div>
    <ActionError failure={failure}/>
  </form>;
}

export function ProposalCreator({findings}: {findings: {id: string;title:string}[]}) {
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
  const [saved,setSaved] = useState(false);
  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();setBusy(true);setFailure(null);setSaved(false);
    try {
      const res = await fetch("/api/security/remediation-proposals",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({finding_id:findingId,action_type:action,action_summary:summary.trim(),impact_summary:impact.trim(),rollback_plan:rollback.trim(),dry_run:true})});
      if (!res.ok) {setFailure(await readActionFailure(res, "The proposal could not be submitted."));return;}
      setSummary("");setImpact("");setRollback("");setSaved(true);router.refresh();
    } catch {setFailure(unavailable);} finally {setBusy(false);}
  }
  const complete = [summary, impact, rollback].every(v => v.trim().length >= MIN_NOTE);
  return <section className="panel"><div className="panel-heading"><div><h2>Propose a security change</h2><p>Reviewable plan only. No execution credentials are accepted.</p></div><span className="label-pill">DRY RUN</span></div>
    {findings.length ? <form className="test-form" onSubmit={submit}>
      <label htmlFor="proposal-finding">Reported finding</label><select id="proposal-finding" value={findingId} onChange={e=>setFindingId(e.target.value)}>{findings.map(f=><option key={f.id} value={f.id}>{f.title}</option>)}</select>
      <label htmlFor="proposal-action">Proposed action</label><select id="proposal-action" value={action} onChange={e=>setAction(e.target.value)}><option value="patch_plan">Patch plan</option><option value="configuration_hardening">Configuration hardening</option><option value="credential_rotation">Credential rotation</option><option value="firewall_review">Firewall review</option></select>
      <label htmlFor="proposal-summary">What would change</label><textarea id="proposal-summary" minLength={MIN_NOTE} maxLength={500} rows={2} value={summary} onChange={e=>setSummary(e.target.value)} required/>
      <label htmlFor="proposal-impact">Impact and maintenance procedure</label><textarea id="proposal-impact" minLength={MIN_NOTE} maxLength={500} rows={2} value={impact} onChange={e=>setImpact(e.target.value)} required/>
      <label htmlFor="proposal-rollback">Rollback / recovery plan</label><textarea id="proposal-rollback" minLength={MIN_NOTE} maxLength={500} rows={2} value={rollback} onChange={e=>setRollback(e.target.value)} required/>
      <small className="field-hint">Each field needs at least {MIN_NOTE} characters.</small>
      <div className="button-pair start"><button disabled={busy || !findingId || !complete} type="submit">{busy ? "Submitting…" : "Submit for independent owner review"}</button></div>
      {saved && <p role="status" className="form-success">Proposal submitted. A different organization owner must review it.</p>}
      <ActionError failure={failure}/>
    </form> : <p className="info-text">No reported findings are waiting for a change proposal.</p>}
  </section>;
}

export function ProposalDecision({id,status,ownRequest}: {id:string;status:string;ownRequest:boolean}) {
  const router = useRouter();const [note,setNote] = useState("");const [busy,setBusy] = useState(false);const [failure,setFailure] = useState<ActionFailure | null>(null);
  async function decide(decision:"approve"|"reject") {
    setBusy(true);setFailure(null);
    try {
      const r=await fetch(`/api/security/remediation-proposals/${id}/decision`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({decision,note:note.trim()})});
      if (!r.ok) {setFailure(await readActionFailure(r, "The decision could not be recorded."));return;}
      setNote("");router.refresh();
    } catch {setFailure(unavailable);} finally {setBusy(false);}
  }
  if(status!=="pending") return <small className="muted">Decision recorded. Execution remains disabled.</small>;
  if(ownRequest) return <small className="muted">A different organization owner must review your request.</small>;
  const ready = note.trim().length >= MIN_NOTE;
  return <div className="alert-action"><label className="micro" htmlFor={`decision-${id}`}>Owner decision note</label><input id={`decision-${id}`} value={note} onChange={e=>setNote(e.target.value)} minLength={MIN_NOTE} maxLength={300} placeholder="Document evidence and approval scope" aria-describedby={`decision-hint-${id}`}/>
    <small id={`decision-hint-${id}`} className="field-hint">At least {MIN_NOTE} characters. Approval needs multi-factor authentication within the last 5 minutes.</small>
    <div className="button-pair"><button type="button" className="secondary" disabled={busy || !ready} onClick={()=>decide("reject")}>Reject</button><button type="button" disabled={busy || !ready} onClick={()=>decide("approve")}>Approve plan</button></div><ActionError failure={failure}/></div>;
}
