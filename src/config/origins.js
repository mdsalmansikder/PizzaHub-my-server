export const PRODUCTION_CLIENT_ORIGIN =
  "https://pizza-hub-my-client.vercel.app";

export function getTrustedOrigins(
  isProduction = process.env.NODE_ENV === "production"
) {
  const defaults = isProduction
    ? [PRODUCTION_CLIENT_ORIGIN]
    : ["http://localhost:3000", "http://127.0.0.1:3000"];
  const origins = [
    process.env.CLIENT_URL,
    process.env.BETTER_AUTH_URL,
    ...defaults,
  ].filter(Boolean);

  return [...new Set(origins.map((origin) => new URL(origin).origin))];
}
