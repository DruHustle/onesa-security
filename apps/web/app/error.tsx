"use client";

import {BrandLockup} from "../components/BrandLockup";

// Server or rendering failures show a recoverable page without internal details.
export default function ErrorPage({reset}: {error: Error & {digest?: string}; reset: () => void}) {
  return (
    <main className="welcome" id="main-content">
      <div className="welcome-inner">
        <BrandLockup/>
        <h1>Something went wrong</h1>
        <p>Onesa Security could not show this page. No change was made. Try again, or come back in a moment.</p>
        <div className="welcome-actions">
          <button type="button" className="primary-button" onClick={() => reset()}>Try again</button>
          <a href="/">Go to Onesa Security</a>
        </div>
      </div>
    </main>
  );
}
