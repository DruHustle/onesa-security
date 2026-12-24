import type { Metadata } from "next";
import Link from "next/link";
import {StatusPage} from "../components/StatusPage";

export const metadata: Metadata = {title: "Page not found"};

export default function NotFound() {
  return (
    <StatusPage title="Page not found" actions={<Link className="primary-link" href="/">Go to Onesa Security</Link>}>
      <p>This Onesa Security page does not exist or has moved.</p>
    </StatusPage>
  );
}
