import type { NextConfig } from "next";
const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  output: "standalone",
  async headers() {
    return [{source: "/(.*)", headers: [
      {key: "X-Content-Type-Options", value: "nosniff"},
      {key: "Referrer-Policy", value: "no-referrer"},
      {key: "X-Frame-Options", value: "DENY"},
      {key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()"},
      // Restrictive directives that need no script nonces: no framing, plugins,
      // base-URL hijacking or cross-site form posts. Sign-in uses top-level redirects.
      {key: "Content-Security-Policy", value: "frame-ancestors 'none'; base-uri 'self'; object-src 'none'; form-action 'self'"},
      {key: "Cross-Origin-Opener-Policy", value: "same-origin"},
    ]}];
  },
};
export default nextConfig;
