"use client";

import {StatusPage} from "../components/StatusPage";

// Server or rendering failures show a recoverable page without internal details.
export default function ErrorPage({reset}: {error: Error & {digest?: string}; reset: () => void}) {
  return (
    <StatusPage title="Something went wrong" actions={<>
      <button type="button" className="primary-button" onClick={() => reset()}>Try again</button>
      <a className="text-link" href="/">Go to Onesa Security</a>
    </>}>
      <p>Onesa Security could not show this page. No change was made. Try again, or come back in a moment.</p>
    </StatusPage>
  );
}
