"use client";
import {useState} from "react";
import {useRouter} from "next/navigation";
import {ActionError, readActionFailure, unavailable, type ActionFailure} from "./ActionError";

export function AlertAction({id, status}: {id: string; status: string}) {
  const router = useRouter();
  const [disposition, setDisposition] = useState("");
  const [failure, setFailure] = useState<ActionFailure | null>(null);
  const [busy, setBusy] = useState(false);
  async function update(next: string) {
    setFailure(null);setBusy(true);
    try {
      const res = await fetch(`/api/security/alerts/${id}`, {method: "PATCH", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({status: next, disposition: next === "closed" ? disposition.trim() : null})});
      if (!res.ok) {setFailure(await readActionFailure(res, "The alert could not be updated.")); return;}
      setDisposition("");router.refresh();
    } catch {setFailure(unavailable);} finally {setBusy(false);}
  }
  if (status === "closed") {
    return <div className="alert-action">
      <div className="button-pair"><button disabled={busy} type="button" className="secondary" onClick={()=>update("investigating")}>{busy ? "Reopening…" : "Reopen investigation"}</button></div>
      <ActionError failure={failure}/>
    </div>;
  }
  return <div className="alert-action"><label htmlFor={`note-${id}`} className="micro">Disposition (required to close)</label><input id={`note-${id}`} type="text" maxLength={300} value={disposition} onChange={e=>setDisposition(e.target.value)} placeholder="What did the investigation find?"/>
    <div className="button-pair">{status !== "investigating" && <button disabled={busy} type="button" className="secondary" onClick={()=>update("investigating")}>Start investigation</button>}<button disabled={busy || !disposition.trim()} type="button" onClick={()=>update("closed")}>{busy ? "Saving…" : "Close case"}</button></div>
    <ActionError failure={failure}/></div>;
}
