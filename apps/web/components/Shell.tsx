import Link from "next/link";
import { canOpenSection, sections } from "../lib/nav";
import { requirementPath, type AccessRequirement } from "../lib/sign-in";
import { requestAccessHref } from "../lib/api-errors";
import { ActiveNavIntoView } from "./ActiveNavIntoView";
import { NavPending } from "./NavPending";
import { Announcer } from "./Announcer";

const roleLabels: Record<string, string> = {viewer: "Viewer", analyst: "Analyst", admin: "Administrator", owner: "Owner"};
export function roleLabel(role: string) {
  return roleLabels[role] ?? role;
}

export const signOutPath = "/session/sign-out";

export function Shell({children, active, name, role, organization}: {children: React.ReactNode; active: string; name?: string; role: string; organization?: string | null}) {
  const available = sections.filter(section => canOpenSection(section, role));
  return (
    <div className="shell">
      <aside className="sidebar">
        <Link className="brand" href="/"><span className="brand-icon" aria-hidden="true">O</span><span className="brand-name"><strong>Onesa</strong> <small>Security</small></span></Link>
        <div className="tenant-box"><span className="tenant-label">Organization</span><strong>{organization || "Your organization"}</strong><span className="tenant-verified"><span className="status-dot" aria-hidden="true"/>Your role: {roleLabel(role)}</span></div>
        <nav aria-label="Security navigation">
          {available.map((s, i) => <div key={s.slug}>
            {(i === 0 || available[i - 1].group !== s.group) && <p className="nav-group">{s.group}</p>}
            <Link href={s.slug ? `/${s.slug}` : "/"} className={`nav-item ${active === s.slug ? "active" : ""}`} aria-current={active === s.slug ? "page" : undefined}>
              <span>{s.short}</span>{!s.live && <span className="small-label">Planned</span>}<NavPending/>
            </Link>
          </div>)}
        </nav>
        <ActiveNavIntoView />
        <div className="sidebar-bottom"><span>Shows only what your organization’s connected sources report.</span><a href="https://docs.onesa.eu">Help and documentation</a></div>
      </aside>
      <div className="workspace">
        <header className="topbar"><div className="topbar-right"><span className="avatar" aria-hidden="true">{name?.slice(0,1).toUpperCase() || "U"}</span><span className="session-name">{name || "Signed-in user"}</span><a href={signOutPath} className="signout">Sign out</a></div></header>
        <main className="content" id="main-content">{children}</main>
        <Announcer/>
        <footer className="footer">Onesa Security · Data comes only from your organization’s connected sources; features that are not ready are marked Planned. · <a href="https://docs.onesa.eu">Documentation</a></footer>
      </div>
    </div>
  );
}

export function SectionHeader({kicker, title, description}: {kicker: string; title: string; description: string}) {
  return <div className="section-head"><div className="eyebrow">{kicker}</div><h1>{title}</h1><p className="description">{description}</p></div>;
}

export function EmptyState({heading, body, action}: {heading: string; body: string; action?: {href: string; label: string}}) {
  return <div className="empty-state"><span aria-hidden="true" className="empty-symbol">◎</span><h3>{heading}</h3><p>{body}</p>{action && <Link className="primary-link" href={action.href}>{action.label}</Link>}</div>;
}

export function Warning({children}: {children: React.ReactNode}) {return <div className="notice" role="note">{children}</div>}

/** Explains why a signed-in member sees no actions on a page. */
export function RoleNote({children}: {children: React.ReactNode}) {return <p className="notice info" role="note">{children}</p>}

export function WorkspaceAccess({message, title = "Onesa Security workspace", requirement, requestAccess = false, returnTo = "/", retry = false}: {message: string; title?: string; requirement?: AccessRequirement; requestAccess?: boolean; returnTo?: string; retry?: boolean}) {
  return (
    <main className="welcome" id="main-content">
      <div className="welcome-inner">
        <div className="brand-icon big" aria-hidden="true">O</div>
        <p className="eyebrow">Onesa Security</p>
        <h1>{title}</h1>
        <p>{message}</p>
        <div className="welcome-actions">
          {requirement === "mfa" && <a className="primary-link" href={requirementPath("mfa", returnTo)}>Verify with multi-factor authentication</a>}
          {requirement === "signin" && <a className="primary-link" href={requirementPath("signin", returnTo)}>Sign in again</a>}
          {requestAccess && <a className="primary-link" href={requestAccessHref}>Request Onesa Security access</a>}
          {!requirement && !requestAccess && retry && <a className="primary-link" href={returnTo}>Try again</a>}
          <a className="secondary-link" href="https://account.onesa.eu/">View my Onesa account</a>
          <a className="text-link" href={signOutPath}>Sign out</a>
        </div>
      </div>
    </main>
  );
}
