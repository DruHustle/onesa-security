export function readSecurityApiConfig(env: NodeJS.ProcessEnv = process.env) {
  const origin = env.ONESA_API_ORIGIN;
  const organization = env.ONESA_ORGANIZATION_ID;
  if (!origin || !organization || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(organization)) {
    return null;
  }
  if (!/^https?:\/\/[^/?#\\\s]+\/?$/.test(origin)) return null;
  try {
    const url = new URL(origin);
    if (url.username || url.password || (env.NODE_ENV === "production" && url.protocol !== "https:")) {
      return null;
    }
    return {origin: url.origin, organization};
  } catch {
    return null;
  }
}
