import type {Metadata} from "next";
import "./opening.css";
import "./globals.css";
export const metadata: Metadata = {
  title: {default: "Onesa Security · From alert to answer", template: "%s | Onesa Security"},
  description: "Onesa Security turns what your own systems report into clear next steps: alerts to investigate, weaknesses to settle, fixes approved by a second person and AI prompts put to the test.",
  robots: {index: false, follow: false},
};
export const dynamic = "force-dynamic";
export default function RootLayout({children}: {children: React.ReactNode}) {
  return <html lang="en"><body><a className="skip" href="#main-content">Skip to main content</a>{children}</body></html>;
}
