// Help and legal pages, hosted on Onesa's public site and shared by every Onesa product.
const links = [
  {label: "Help and contact", href: "https://onesa.eu/en/contact"},
  {label: "Privacy", href: "https://onesa.eu/en/privacy"},
  {label: "Imprint", href: "https://onesa.eu/en/impressum"},
  {label: "Accessibility", href: "https://onesa.eu/en/accessibility"},
] as const;

export function SiteLinks({documentation = false}: {documentation?: boolean}) {
  return <nav className="site-links" aria-label="Help and legal"><ul>
    {documentation && <li><a href="https://docs.onesa.eu">Documentation</a></li>}
    {links.map(link => <li key={link.href}><a href={link.href}>{link.label}</a></li>)}
  </ul></nav>;
}
