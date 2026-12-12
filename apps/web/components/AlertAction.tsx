"use client";
import {useState} from "react";
import {useRouter} from "next/navigation";
import {ActionError, readActionFailure, unavailable, type ActionFailure} from "./ActionError";
import {announce} from "./Announcer";

// Investigating records the member who took the alert (the API's assigned_to field);
// closing and reopening keep that investigator.
export function AlertAction({id, status, assignedTo, me}: {id: string; status: string; assignedTo: string | null; me: string}) {
  const router = useRouter();
  const [disposition, setDisposition] = useState("");
  const [failure, setFailure] = useState<ActionFailure | null>(null);
  const [busy, setBusy] = useState<"" | "start" | "close" | "reopen">("");
  async function update(next: "investigating" | "closed", kind: "start" | "close" | "reopen", investigator: string | null) {
    setFailure(null);setBusy(kind);
    try {
      const res = await fetch(`/api/security/alerts/${id}`, {method: "PATCH", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({status: next, assigned_to: investigator, disposition: next === "closed" ? disposition.trim() : null})});
      if (!res.ok) {setFailure(await readActionFailure(res, "The alert could not be updated.")); return;}
      setDisposition("");
      announce(kind === "start" ? "Investigation started. You are the investigator." : kind === "close" ? "Alert closed. Find it under Closed." : "Alert reopened for investigation.");
      router.refresh();
    } catch {setFailure(unavailable);} finally {setBusy("");}
  }
  if (status === "closed") {
    return <div className="alert-action">
      <div className="button-pair"><button disabled={Boolean(busy)} type="button" className="secondary" onClick={()=>update("investigating", "reopen", assignedTo || me || null)}>{busy ? "Reopening…" : "Reopen investigation"}</button></div>
      <ActionError failure={failure}/>
    </div>;
  }
  const mine = Boolean(me) && assignedTo === me;
  return <div className="alert-action">
    {(status !== "investigating" || !mine) && <div className="button-pair start"><button disabled={Boolean(busy)} type="button" className="secondary" onClick={()=>update("investigating", "start", me || null)}>
      {busy === "start" ? "Starting…" : status === "investigating" ? "Take over investigation" : "Start investigation"}</button></div>}
    <label htmlFor={`note-${id}`}>What did you find?</label>
    <input id={`note-${id}`} type="text" maxLength={300} value={disposition} onChange={e=>setDisposition(e.target.value)} placeholder="For example: expected vendor update task" aria-describedby={`note-hint-${id}`}/>
    <small id={`note-hint-${id}`} className="field-hint">Required to close the alert. Visible to your organization.</small>
    <div className="button-pair start"><button disabled={Boolean(busy) || !disposition.trim()} type="button" onClick={()=>update("closed", "close", assignedTo || me || null)}>{busy === "close" ? "Closing…" : "Close alert"}</button></div>
    <ActionError failure={failure}/></div>;
}
