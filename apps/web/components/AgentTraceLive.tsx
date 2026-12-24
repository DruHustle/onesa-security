"use client";
import {useEffect,useState} from "react";
import {agentStepLabel, formatUtc} from "../lib/format";
import {DataTable} from "./DataTable";
import {EmptyState} from "./EmptyState";
import {ActionError, readActionFailure, type ActionFailure} from "./ActionError";
export type AgentSpan = {trace_id:string;span_id:string;parent_span_id:string|null;agent_ref:string;phase:string;outcome:string;elapsed_us:number;occurred_at:string;received_at:string};
export function AgentTraceLive({initial}: {initial:AgentSpan[]}) {
  const [spans,setSpans]=useState(initial);
  const [feed,setFeed]=useState<"active"|"unavailable">("active");
  const [failure,setFailure]=useState<ActionFailure|null>(null);
  useEffect(()=>{
    let stopped=false;
    let busy=false;
    let timer:ReturnType<typeof setInterval>|undefined;
    const poll=async()=>{
      if(busy||document.visibilityState!=="visible")return;
      busy=true;
      const controller=new AbortController();
      const timeout=setTimeout(()=>controller.abort(),4000);
      try{
        const r=await fetch("/api/security/ai/agent-traces",{cache:"no-store",headers:{Accept:"application/json"},signal:controller.signal});
        if(r.status===401||r.status===403){
          // The session or access ended (tokens last minutes, without refresh): stop
          // polling and offer the sign-in or verification step instead of retrying.
          const ended=await readActionFailure(r,"Your Onesa session has ended. Sign in again to continue.");
          if(!stopped){stopped=true;clearInterval(timer);setFeed("unavailable");setFailure(ended);}
          return;
        }
        if(!r.ok)throw new Error("Trace API not available");
        const data:unknown=await r.json();
        if(!Array.isArray(data))throw new Error("Invalid trace response");
        if(!stopped){setSpans(data as AgentSpan[]);setFeed("active");}
      }catch{if(!stopped)setFeed("unavailable");}
      finally{clearTimeout(timeout);busy=false;}
    };
    timer=setInterval(poll,2000);
    return ()=>{stopped=true;clearInterval(timer);};
  },[]);
  return <section className="panel" aria-label="AI agent execution spans">
    <div className="panel-heading"><div><h2>Agent steps</h2>
      <p>The latest 100 steps. Updates every two seconds while this page is open.</p></div>
      <span role="status" className="label-pill">{feed==="active"?"Live":failure?"Paused":"Not updating"}</span></div>
    <ActionError failure={failure}/>
    {feed==="unavailable" && !failure && <p className="form-error" role="alert">New steps can’t be loaded right now. The list shows the last steps received; it retries automatically.</p>}
    <p className="info-text">Durations are reported by the agents themselves. Prompts, tool arguments and credentials are never collected.</p>
    {spans.length ? <DataTable label="Agent steps" columns={["Agent", "Trace", "Step / parent", "Phase", "Outcome", "Duration", "Happened"]} rows={spans.map(x => ({key: x.span_id, cells: [
      x.agent_ref, <span className="mono">{x.trace_id.slice(0, 8)}</span>, <span className="mono">{x.span_id.slice(0, 8)} / {x.parent_span_id?.slice(0, 8) || "root"}</span>,
      agentStepLabel(x.phase), agentStepLabel(x.outcome), `${(x.elapsed_us / 1000).toFixed(2)} ms`, formatUtc(x.occurred_at)]}))}/>
    : <EmptyState heading="No agent steps yet" body="Steps appear here once an AI agent is instrumented with the Onesa Security tracer. An empty list does not mean your agents are safe."/>}
  </section>;
}
