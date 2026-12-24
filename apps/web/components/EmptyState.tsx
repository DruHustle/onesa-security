import Link from "next/link";

/** The product's ring, drawn rather than typed so it looks the same in every font. */
function EmptySymbol() {
  return <svg className="empty-symbol" viewBox="0 0 40 40" fill="none" stroke="currentColor" aria-hidden="true" focusable="false"><circle cx="20" cy="20" r="9" strokeWidth="4"/><circle cx="20" cy="20" r="17.5" strokeWidth="1.5" strokeDasharray="3 5"/></svg>;
}

export function EmptyState({heading, body, action}: {heading: string; body: string; action?: {href: string; label: string}}) {
  return <div className="empty-state"><EmptySymbol/><h3>{heading}</h3><p>{body}</p>{action && <Link className="primary-link" href={action.href}>{action.label}</Link>}</div>;
}
