import Link from "next/link";

// Onesa brand lockup (owner standard, 2026-12-11): Security's mark, then "onesa",
// then a small "security" on the same baseline. The parts are hidden from screen
// readers so the lockup is announced once, as "Onesa Security".
export function BrandLockup({href, decorative = false}: {href?: string; decorative?: boolean}) {
  const parts = <>
    <span className="lockup-mark" aria-hidden="true"><svg viewBox="0 0 64 64" focusable="false"><circle cx="32" cy="32" r="15" fill="none" stroke="currentColor" strokeWidth="7"/></svg></span>
    <span className="lockup-word" aria-hidden="true">onesa <small>security</small></span>
  </>;
  if (href) return <Link className="lockup" href={href} aria-label="Onesa Security">{parts}</Link>;
  return decorative ? <div className="lockup" aria-hidden="true">{parts}</div>
    : <div className="lockup" role="img" aria-label="Onesa Security">{parts}</div>;
}
