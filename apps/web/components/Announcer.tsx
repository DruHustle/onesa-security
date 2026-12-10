"use client";

import { useEffect, useState } from "react";

const EVENT = "onesa-security:announce";

/** Confirms a finished action. The message survives the page refresh that follows it. */
export function announce(message: string) {
  window.dispatchEvent(new CustomEvent(EVENT, {detail: message}));
}

export function Announcer() {
  const [message, setMessage] = useState("");
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const show = (event: Event) => {
      setMessage((event as CustomEvent<string>).detail);
      clearTimeout(timer);
      timer = setTimeout(() => setMessage(""), 7000);
    };
    window.addEventListener(EVENT, show);
    return () => { window.removeEventListener(EVENT, show); clearTimeout(timer); };
  }, []);
  return <div className="toast-region" role="status" aria-live="polite">
    {message && <div className="toast"><span aria-hidden="true" className="toast-mark">✓</span><span>{message}</span>
      <button type="button" className="toast-close" onClick={() => setMessage("")} aria-label="Dismiss message">×</button></div>}
  </div>;
}
