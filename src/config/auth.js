import { betterAuth } from "better-auth";
import { mongodbAdapter } from "@better-auth/mongo-adapter";
import { jwt } from "better-auth/plugins";
import { APIError, createAuthMiddleware } from "better-auth/api";
import { getDb } from "./db.js";
import { getAuthJwtSettings } from "./environment.js";
import { getTrustedOrigins } from "./origins.js";
import { validatePasswordStrength } from "../utils/validators.js";

let authInstance = null;
let authPromise = null;

export async function getAuth() {
  if (authInstance) return authInstance;
  if (authPromise) return authPromise;

  authPromise = (async () => {
    const db = await getDb();

    const hasGoogleClientId = Boolean(process.env.GOOGLE_CLIENT_ID);
    const hasGoogleClientSecret = Boolean(process.env.GOOGLE_CLIENT_SECRET);
    if (hasGoogleClientId !== hasGoogleClientSecret) {
      throw new Error(
        "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET must both be configured."
      );
    }

    const socialProviders = {};
    if (hasGoogleClientId && hasGoogleClientSecret) {
      socialProviders.google = {
        clientId: process.env.GOOGLE_CLIENT_ID,
        clientSecret: process.env.GOOGLE_CLIENT_SECRET,
        options: {
          overrideUserInfoOnSignIn: false,
        },
        mapProfileToUser: () => ({
          role: "customer",
          isBlocked: false,
          subscriptionPlan: "free",
        }),
      };
    }

    const trustedOrigins = getTrustedOrigins();
    const jwtSettings = getAuthJwtSettings();

    authInstance = betterAuth({
      database: mongodbAdapter(db),
      baseURL: jwtSettings.baseURL,
      secret:
        process.env.BETTER_AUTH_SECRET ||
        (process.env.NODE_ENV === "test"
          ? "test-only-better-auth-secret-32-chars-min"
          : undefined),
      trustedOrigins,
      advanced: {
        useSecureCookies: process.env.NODE_ENV === "production",
        defaultCookieAttributes: {
          sameSite: process.env.NODE_ENV === "production" ? "none" : "lax",
        },
      },
      emailAndPassword: {
        enabled: true,
        minPasswordLength: 6,
      },
      account: {
        accountLinking: {
          enabled: true,
          requireLocalEmailVerified: true,
          allowDifferentEmails: false,
          disableImplicitLinking: false,
        },
      },
      socialProviders,
      user: {
        modelName: "users",
        additionalFields: {
          role: {
            type: ["vendor", "customer", "admin"],
            required: true,
            defaultValue: "customer",
            input: true,
          },
          isBlocked: {
            type: "boolean",
            required: false,
            defaultValue: false,
            input: false,
          },
          businessName: {
            type: "string",
            required: false,
            input: true,
          },
          subscriptionPlan: {
            type: ["free", "premium"],
            required: false,
            defaultValue: "free",
            input: false,
          },
          subscriptionExpiresAt: {
            type: "date",
            required: false,
            input: false,
          },
        },
      },
      databaseHooks: {
        user: {
          create: {
            before: async (user) => {
              const requestedRole = user.role || "customer";
              if (requestedRole === "admin") {
                throw new APIError("FORBIDDEN", {
                  message: "Public admin registration is not allowed.",
                });
              }
              if (!["vendor", "customer"].includes(requestedRole)) {
                throw new APIError("BAD_REQUEST", {
                  message: "Role must be either vendor or customer.",
                });
              }
              return {
                data: {
                  ...user,
                  role: requestedRole,
                  isBlocked: false,
                  subscriptionPlan: "free",
                  subscriptionExpiresAt: null,
                },
              };
            },
          },
          update: {
            // Defense in depth: privileged fields must never be writable through
            // any Better Auth user-update path (the profile route uses MongoDB
            // directly and is validated separately).
            before: async (data) => {
              const forbiddenFields = [
                "role",
                "isBlocked",
                "subscriptionPlan",
                "subscriptionExpiresAt",
              ];
              for (const field of forbiddenFields) {
                if (field in (data || {})) {
                  throw new APIError("FORBIDDEN", {
                    message: `Updating '${field}' is not permitted.`,
                  });
                }
              }
              return { data };
            },
          },
        },
      },
      plugins: [
        jwt({
          jwt: {
            issuer: jwtSettings.issuer,
            audience: jwtSettings.audience,
          },
        }),
      ],
      hooks: {
        before: createAuthMiddleware(async (ctx) => {
          if (ctx.path === "/update-user") {
            const privilegedFields = [
              "role",
              "isBlocked",
              "subscriptionPlan",
              "subscriptionExpiresAt",
            ];
            for (const field of privilegedFields) {
              if (Object.prototype.hasOwnProperty.call(ctx.body || {}, field)) {
                throw new APIError("FORBIDDEN", {
                  message: `Updating '${field}' is not permitted.`,
                });
              }
            }
          }
          if (ctx.path === "/sign-up/email") {
            const passwordError = validatePasswordStrength(ctx.body?.password);
            if (passwordError) {
              throw new APIError("UNPROCESSABLE_ENTITY", {
                message: passwordError,
              });
            }
            if (ctx.body?.role === "admin") {
              throw new APIError("FORBIDDEN", {
                message: "Public admin registration is not allowed.",
              });
            }
          }
        }),
      },
      session: {
        cookieCache: {
          enabled: true,
          strategy: "jwt",
          maxAge: 7 * 24 * 60 * 60,
        },
      },
    });

    return authInstance;
  })();

  return authPromise;
}

export function resetAuthInstance() {
  authInstance = null;
  authPromise = null;
}
