// Onesa Security's own line icons (24 × 24, drawn for this product; no icon library or stock art).
// Decorative next to a visible heading, so hidden from screen readers.
const paths: Record<string, React.ReactNode> = {
  overview: <><rect x="4" y="4" width="7" height="7" rx="1.5"/><rect x="13" y="4" width="7" height="7" rx="1.5"/><rect x="4" y="13" width="7" height="7" rx="1.5"/><rect x="13" y="13" width="7" height="7" rx="1.5"/></>,
  "ai-security": <><path d="M4 5h16v11H10l-4 3.5V16H4z"/><path d="m9 10.5 2 2 4-4"/></>,
  "ai-agent-traces": <><circle cx="6" cy="6" r="2.2"/><circle cx="18" cy="12" r="2.2"/><circle cx="6" cy="18" r="2.2"/><path d="M8.2 6.8 15.8 11M8.2 17.2l7.6-4.2"/></>,
  "threat-detection": <path d="M3 12h4l3-7 4 14 3-7h4"/>,
  "security-operations": <><path d="M6 16v-5a6 6 0 0 1 12 0v5l1.8 2H4.2z"/><path d="M10 20.5a2 2 0 0 0 4 0"/></>,
  "assets-endpoints": <><rect x="4" y="4" width="16" height="6.5" rx="1.5"/><rect x="4" y="13.5" width="16" height="6.5" rx="1.5"/><path d="M8 7.25h.01M8 16.75h.01"/></>,
  vulnerabilities: <><path d="M12 3 20 6v6c0 4.6-3.4 7.9-8 9-4.6-1.1-8-4.4-8-9V6z"/><path d="M12 8.5v4.5M12 16.2h.01"/></>,
  "cloud-app-security": <path d="M7.5 18.5h9.5a4 4 0 0 0 .4-8A5.5 5.5 0 0 0 6.8 9.3 4.6 4.6 0 0 0 7.5 18.5z"/>,
  "security-upgrades": <><path d="m2.5 12.5 4 4 9-9"/><path d="m11 16 .5.5 9-9"/></>,
  "compliance-reports": <><rect x="8" y="3" width="8" height="3.5" rx="1"/><path d="M8 4.8H5.5V21h13V4.8H16"/><path d="m9 13.5 2 2 4-4"/></>,
  bell: <><path d="M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15z"/><path d="M10 20.5a2.2 2.2 0 0 0 4 0"/></>,
  integrations: <><path d="M9 3v5M15 3v5M7 8h10v3a5 5 0 0 1-10 0zM12 16v5"/></>,
  administration: <><path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/></>,
};

export function Icon({name}: {name: string}) {
  const shape = paths[name] ?? paths.overview;
  return <svg className="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">{shape}</svg>;
}

/** Hero illustration: the Security mark at the centre with the systems that report to it. No data is shown. */
export function HeroArt() {
  const nodes = [[64, 70, "assets-endpoints"], [300, 58, "threat-detection"], [42, 196, "ai-security"], [312, 200, "vulnerabilities"], [180, 26, "security-operations"]] as const;
  return <svg className="hero-art" viewBox="0 0 360 260" role="img" aria-label="Illustration: your systems reporting to Onesa Security">
    <circle className="hero-ring" cx="180" cy="135" r="62"/>
    <circle className="hero-ring faint" cx="180" cy="135" r="104"/>
    {nodes.map(([x, y]) => <line key={`l${x}`} className="hero-link" x1="180" y1="135" x2={x} y2={y}/>)}
    {nodes.map(([x, y, name]) => <g key={name} transform={`translate(${x - 21} ${y - 21})`}>
      <rect className="hero-node" width="42" height="42" rx="12"/>
      <g transform="translate(9 9)" className="hero-node-icon" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">{paths[name]}</g>
    </g>)}
    <rect x="146" y="101" width="68" height="68" rx="19" fill="url(#hero-mark)"/>
    <circle cx="180" cy="135" r="16" fill="none" stroke="#06151b" strokeWidth="7.5"/>
    <defs><linearGradient id="hero-mark" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#51e7b6"/><stop offset="1" stopColor="#2477ab"/></linearGradient></defs>
  </svg>;
}
