"use client";

import { useLinkStatus } from "next/link";

/** Shows that a section is opening: pages render on the server and can take a moment. */
export function NavPending() {
  const {pending} = useLinkStatus();
  return pending ? <span className="nav-pending" role="status" aria-label="Opening"/> : null;
}
