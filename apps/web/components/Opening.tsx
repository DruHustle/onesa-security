import portrait from "../assets/opening/security-portrait.webp";
import medium from "../assets/opening/security-1440.webp";
import large from "../assets/opening/security-2200.webp";
import {BrandLockup} from "./BrandLockup";

// The first view of Onesa Security: one original illustration, one line, one action. Onesa rendered
// the artwork (no photograph, no real data hall) and it always sits on a dark ink, so the copy keeps
// its contrast in both colour schemes. Imported files get hashed /_next/static addresses, which the
// sign-in proxy already skips and browsers may cache for good.
const sources = `${medium.src} 1440w, ${large.src} 2200w`;

export function Opening({children}: {children: React.ReactNode}) {
  return (
    <header className="opening">
      <link rel="preload" as="image" media="(max-width: 47.99rem)" href={portrait.src} fetchPriority="high"/>
      <link rel="preload" as="image" media="(min-width: 48rem)" href={medium.src} imageSrcSet={sources} imageSizes="100vw" fetchPriority="high"/>
      <picture className="opening-art">
        <source media="(max-width: 47.99rem)" srcSet={portrait.src} width={portrait.width} height={portrait.height}/>
        <img src={medium.src} srcSet={sources} sizes="100vw" width={large.width} height={large.height} fetchPriority="high" decoding="async"
          alt="Illustration: a glowing mint ring around a shield, in the aisle of a data hall."/>
      </picture>
      <div className="opening-bar">
        <BrandLockup/>
        <a href="#welcome-features">What it does</a>
      </div>
      <div className="opening-copy">{children}</div>
    </header>
  );
}
