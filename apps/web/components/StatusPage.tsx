import {BrandLockup} from "./BrandLockup";

// One layout for the pages that only explain something: no access yet, page not found, an error.
// The picture (a CSS background, so it never loads elsewhere) is the quiet side of the opening
// artwork, server racks only: a shield with a check mark would send the wrong signal next to a refusal.
export function StatusPage({title, children, actions}: {title: string; children: React.ReactNode; actions: React.ReactNode}) {
  return (
    <main className="status-page" id="main-content">
      <div className="status-art">
        <BrandLockup/>
      </div>
      <div className="status-copy">
        <h1>{title}</h1>
        {children}
        <div className="status-actions">{actions}</div>
      </div>
    </main>
  );
}
