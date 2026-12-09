import Link from "next/link";
import { canOpenSection, sections } from "../lib/nav";
import { requirementPath, type AccessRequirement } from "../lib/sign-in";
import { ActiveNavIntoView } from "./ActiveNavIntoView";

const roleLabels: Record<string, string> = {viewer: "Viewer", analyst: "Analyst", admin: "Administrator", owner: "Owner"};
export function roleLabel(role: string) {
  return roleLabels[role] ?? role;
}

export function Shell({children, active, name, role, organization}: {children: React.ReactNode; active: string; name?: string; role: string; organization?: string | null}) {
  const available = sections.filter(section => canOpenSection(section, role));
  return (
    <div className="shell">
      <aside className="sidebar">
        <Link className="brand" href="/" aria-label="Onesa Security home"><span className="brand-icon" aria-hidden="true">O</span><span><strong>ONESA</strong><small>SECURITY</small></span></Link>
        <div className="tenant-box"><span className="muted micro">ORGANIZATION</span><strong>{organization || "Your organization"}</strong><span className="tenant-verified"><span className="status-dot"/> {roleLabel(role)} · verified membership</span></div>
        <nav aria-label="Security navigation">
          {available.map((s, i) => <div key={s.slug}>
            {(i === 0 || available[i - 1].group !== s.group) && <p className="nav-group">{s.group}</p>}
            <Link href={s.slug ? `/${s.slug}` : "/"} className={`nav-item ${active === s.slug ? "active" : ""}`} aria-current={active === s.slug ? "page" : undefined}>
              <span>{s.short}</span>{!s.live && <span className="small-label">Planned</span>}
            </Link>
          </div>)}
        </nav>
        <ActiveNavIntoView />
        <div className="sidebar-bottom"><span>Onesa UG · Foundation build</span><span>Security results require real telemetry.</span></div>
      </aside>
      <div className="workspace">
        <header className="topbar"><div className="topbar-left"><span className="eyebrow">ONESA / SECURITY CONTROL PLANE</span></div><div className="topbar-right"><span className="avatar" aria-hidden="true">{name?.slice(0,1).toUpperCase() || "U"}</span><span className="session-name">{name || "Signed-in user"}</span><a href="/auth/logout" className="signout">Sign out</a></div></header>
        <main className="content" id="main-content">{children}</main>
        <footer className="footer">Onesa Security · Real data only · Missing capabilities are explicitly labeled · <a href="https://docs.onesa.eu">Documentation</a></footer>
      </div>
    </div>
  );
}

export function SectionHeader({kicker, title, description}: {kicker: string; title: string; description: string}) {
  return <div className="section-head"><div className="eyebrow">{kicker}</div><h1>{title}</h1><p className="description">{description}</p></div>;
}

export function EmptyState({heading, body}: {heading: string; body: string}) {
  return <div className="empty-state"><span aria-hidden="true" className="empty-symbol">◎</span><h3>{heading}</h3><p>{body}</p></div>;
}

export function Warning({children}: {children: React.ReactNode}) {return <div className="notice" role="status">{children}</div>}

export function WorkspaceAccess({message, requirement, returnTo = "/", retry = false}: {message: string; requirement?: AccessRequirement; returnTo?: string; retry?: boolean}) {
  return (
    <main className="welcome" id="main-content">
      <div className="welcome-inner">
        <div className="brand-icon big" aria-hidden="true">O</div>
        <h1>Onesa Security workspace</h1>
        <p>{message}</p>
        <div className="welcome-actions">
          {requirement === "mfa" && <a className="primary-link" href={requirementPath("mfa", returnTo)}>Verify with multi-factor authentication</a>}
          {requirement === "signin" && <a className="primary-link" href={requirementPath("signin", returnTo)}>Sign in again</a>}
          {!requirement && retry && <a className="primary-link" href={returnTo}>Try again</a>}
          <a href="https://account.onesa.eu/">View my Onesa account</a>
          <a href="/auth/logout">Sign out of Onesa</a>
        </div>
      </div>
    </main>
  );
}
