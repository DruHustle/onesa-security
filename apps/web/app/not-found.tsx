import type { Metadata } from "next";
import Link from "next/link";

export const metadata: Metadata = {title: "Page not found"};

export default function NotFound() {
  return (
    <main className="welcome" id="main-content">
      <div className="welcome-inner">
        <div className="brand-icon big" aria-hidden="true">O</div>
        <h1>Page not found</h1>
        <p>This Onesa Security page does not exist or has moved.</p>
        <div className="welcome-actions"><Link className="primary-link" href="/">Go to Onesa Security</Link></div>
      </div>
    </main>
  );
}
