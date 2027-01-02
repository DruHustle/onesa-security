"use client";
import {useEffect, useState} from "react";
import {useRouter} from "next/navigation";
import {ActionError, readActionFailure, unavailable, type ActionFailure} from "./ActionError";
import {announce} from "./Announcer";

// The typed name survives the multi-factor step-up, which leaves this page. The credential never touches storage.
const draftKey = "onesa-security:collector-name";

type Enrolled = {name: string; credential: string; expires_at: string};

export function CollectorEnroll() {
  const router = useRouter();
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<ActionFailure | null>(null);
  const [enrolled, setEnrolled] = useState<Enrolled | null>(null);
  const [copied, setCopied] = useState(false);
  useEffect(() => { try { const kept = sessionStorage.getItem(draftKey); if (kept) setName(kept); } catch { /* storage unavailable */ } }, []);
  function keep(value: string) { setName(value); try { if (value) sessionStorage.setItem(draftKey, value); else sessionStorage.removeItem(draftKey); } catch { /* storage unavailable */ } }
  async function enroll(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setBusy(true); setFailure(null);
    try {
      const res = await fetch("/api/security/collectors", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({name: name.trim()})});
      if (!res.ok) { setFailure(await readActionFailure(res, "The collector could not be added.")); return; }
      const body = await res.json() as {credential: string; expires_at: string};
      setEnrolled({name: name.trim(), credential: body.credential, expires_at: body.expires_at});
      keep(""); setCopied(false);
      announce(`Collector “${name.trim()}” added. Copy its credential now; it is shown only once.`);
    } catch { setFailure(unavailable); } finally { setBusy(false); }
  }
  async function copy() {
    if (!enrolled) return;
    try { await navigator.clipboard.writeText(enrolled.credential); setCopied(true); announce("Credential copied."); }
    catch { setCopied(false); announce("Copying is blocked here. Select the credential and copy it yourself."); }
  }
  function done() { setEnrolled(null); router.refresh(); }
  if (enrolled) {
    const expires = new Date(enrolled.expires_at.endsWith("Z") || /[+-]\d\d:\d\d$/.test(enrolled.expires_at) ? enrolled.expires_at : enrolled.expires_at + "Z");
    return <div className="credential-once" role="group" aria-labelledby="credential-heading">
      <h3 id="credential-heading">Copy the credential for “{enrolled.name}” now</h3>
      <p>It is shown only once. Onesa Security keeps only a one-way hash, so nobody can show it to you again.</p>
      <label htmlFor="collector-credential">Collector credential</label>
      <textarea id="collector-credential" className="mono" readOnly rows={3} value={enrolled.credential} onFocus={e => e.currentTarget.select()}/>
      <p className="field-hint">Store it in a protected file on the collector host. It expires on {expires.toUTCString().replace(" GMT", " UTC")}; revoke it here if it leaks.</p>
      <div className="button-pair start">
        <button type="button" onClick={copy}>{copied ? "Copied" : "Copy credential"}</button>
        <button type="button" className="secondary" onClick={done}>I have stored it</button>
      </div>
    </div>;
  }
  const ready = name.trim().length >= 3;
  return <form className="test-form" onSubmit={enroll}>
    <label htmlFor="collector-name">Collector name</label>
    <input id="collector-name" className="text-field" value={name} onChange={e => keep(e.target.value)} minLength={3} maxLength={150} required placeholder="Head office servers" aria-describedby="collector-name-hint"/>
    <small id="collector-name-hint" className="field-hint">A name your team recognises, 3–150 characters. Adding a collector needs a multi-factor check from the last 5 minutes.</small>
    <div className="button-pair start"><button type="submit" disabled={busy || !ready}>{busy ? "Adding…" : "Add collector"}</button></div>
    <ActionError failure={failure}/>
  </form>;
}

export function CollectorRevoke({id, name, ended = false}: {id: string; name: string; ended?: boolean}) {
  const router = useRouter();
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<ActionFailure | null>(null);
  async function revoke() {
    setBusy(true); setFailure(null);
    try {
      const res = await fetch(`/api/security/collectors/${id}/revoke`, {method: "POST", headers: {"Content-Type": "application/json"}, body: "{}"});
      if (!res.ok) { setFailure(await readActionFailure(res, "The collector could not be revoked.")); return; }
      announce(`Collector “${name}” revoked. Its credential no longer works.`);
      // This button is about to go. From the heading, the next Tab reaches the first collector in the list.
      document.getElementById("collectors-heading")?.focus({preventScroll: true});
      setConfirming(false);
      router.refresh();
    } catch { setFailure(unavailable); } finally { setBusy(false); }
  }
  if (!confirming) return <div className="row-action"><button type="button" className="secondary" onClick={() => setConfirming(true)}>Revoke</button></div>;
  return <div className="row-action">
    <p className="field-hint">Revoke “{name}”? {ended ? "It has already ended. Revoke it if you no longer need it." : "Its credential stops working at once, and its systems may no longer be watched."} This can’t be undone; add a new collector to reconnect.</p>
    <div className="button-pair start">
      <button type="button" className="danger" disabled={busy} onClick={revoke}>{busy ? "Revoking…" : "Revoke now"}</button>
      <button type="button" className="secondary" disabled={busy} onClick={() => { setConfirming(false); setFailure(null); }}>Keep it</button>
    </div>
    <ActionError failure={failure}/>
  </div>;
}
