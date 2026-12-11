export function configureProxyTrust(app, isVercel = process.env.VERCEL === "1") {
  // Vercel overwrites X-Forwarded-For with the public client IP before invoking the function.
  app.set("trust proxy", isVercel ? 1 : false);
}
