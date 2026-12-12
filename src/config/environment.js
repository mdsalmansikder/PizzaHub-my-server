export function getAuthJwtSettings(env = process.env) {
  const baseURL =
    env.BETTER_AUTH_URL || `http://localhost:${env.PORT || 8000}`;

  return {
    baseURL,
    issuer: env.JWT_ISSUER?.trim() || baseURL,
    audience: env.JWT_AUDIENCE?.trim() || baseURL,
  };
}

export function assertProductionEnvironment(env = process.env) {
  if (env.NODE_ENV !== "production") return;

  const required = ["MONGODB_URI", "BETTER_AUTH_URL", "BETTER_AUTH_SECRET"];
  const missing = required.filter((name) => !env[name]?.trim());
  if (missing.length) {
    throw new Error(
      `Missing required production environment variables: ${missing.join(", ")}.`
    );
  }

  if (env.BETTER_AUTH_SECRET.length < 32) {
    throw new Error("BETTER_AUTH_SECRET must be at least 32 characters in production.");
  }

  for (const name of ["BETTER_AUTH_URL", "CLIENT_URL"]) {
    if (!env[name]) continue;

    let url;
    try {
      url = new URL(env[name]);
    } catch {
      throw new Error(`${name} must be a valid HTTPS origin in production.`);
    }

    if (url.protocol !== "https:" || url.origin !== env[name].replace(/\/+$/, "")) {
      throw new Error(`${name} must be a valid HTTPS origin in production.`);
    }
  }
}
