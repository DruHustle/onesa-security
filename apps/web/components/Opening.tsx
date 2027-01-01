import upright from "../assets/opening/security-rack-upright.webp";
import medium from "../assets/opening/security-rack-1024.webp";
import large from "../assets/opening/security-rack-1536.webp";
import {BrandLockup} from "./BrandLockup";

// The first view of Onesa Security: one picture, one line, one action. The pictures look like
// photographs but are AI-generated for Onesa: no real server room, no customer system. They are dark
// on purpose and sit on a dark ink, so the copy keeps its contrast in both colour schemes. Imported
// files get hashed /_next/static addresses, which the sign-in proxy already skips and browsers may
// cache for good.
const sources = `${medium.src} 1024w, ${large.src} 1536w`;
// The 3:2 picture covers the whole first view, so in a tall window its width follows the height.
const sizes = "max(100vw, min(150vh, 90rem))";

export function Opening({children}: {children: React.ReactNode}) {
  return (
    <header className="opening">
      <link rel="preload" as="image" media="(max-width: 47.99rem)" href={upright.src} fetchPriority="high"/>
      <link rel="preload" as="image" media="(min-width: 48rem)" href={medium.src} imageSrcSet={sources} imageSizes={sizes} fetchPriority="high"/>
      <picture className="opening-art">
        <source media="(max-width: 47.99rem)" srcSet={upright.src} width={upright.width} height={upright.height}/>
        <img src={medium.src} srcSet={sources} sizes={sizes} width={large.width} height={large.height} fetchPriority="high" decoding="async"
          alt="Illustration: an open server rack in a server room, its door with a key in the lock."/>
      </picture>
      <div className="opening-bar">
        <BrandLockup/>
        <a href="#welcome-features">What it does</a>
      </div>
      <div className="opening-copy">{children}</div>
    </header>
  );
}
