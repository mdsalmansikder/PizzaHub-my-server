import { rateLimit } from "express-rate-limit";

const skipInTest = () => process.env.NODE_ENV === "test" && process.env.ENABLE_RATE_LIMIT_IN_TEST !== "true";

// Only brute-force-sensitive auth endpoints are limited. Session/JWKS/token
// lookups happen on every page load and API call, so limiting them would lock
// legitimate users out of the app.
const AUTH_RATE_LIMITED_PATHS = new Set([
  "/sign-in/email",
  "/sign-up/email",
  "/sign-in/social",
  "/callback/google",
]);

const skipAuthLimiter = (req) => {
  if (skipInTest()) return true;
  const path = String(req.path || "").replace(/\/+$/, "");
  return !AUTH_RATE_LIMITED_PATHS.has(path);
};

export const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 40,
  standardHeaders: true,
  legacyHeaders: false,
  skip: skipAuthLimiter,
  message: {
    success: false,
    message: "Too many authentication requests. Please try again later.",
  },
});

export const sensitiveLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
  skip: skipInTest,
  message: {
    success: false,
    message: "Too many requests. Please slow down.",
  },
});
