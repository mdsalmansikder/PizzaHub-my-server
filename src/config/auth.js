import { betterAuth } from "better-auth";
import { mongodbAdapter } from "@better-auth/mongo-adapter";
import { jwt } from "better-auth/plugins";
import { APIError, createAuthMiddleware } from "better-auth/api";
import { getDb } from "./db.js";
import { validatePasswordStrength } from "../utils/validators.js";

let authInstance = null;
let authPromise = null;

export async function getAuth() {
  if (authInstance) return authInstance;
  if (authPromise) return authPromise;

  authPromise = (async () => {
    const db = await getDb();

    const socialProviders = {};
    if (process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET) {
      socialProviders.google = {
        clientId: process.env.GOOGLE_CLIENT_ID,
        clientSecret: process.env.GOOGLE_CLIENT_SECRET,
        mapProfileToUser: () => ({
          role: "customer",
          isBlocked: false,
          subscriptionPlan: "free",
        }),
      };
    }

    const trustedOrigins = [
      process.env.CLIENT_URL,
      process.env.BETTER_AUTH_URL,
    ].filter(Boolean);

    authInstance = betterAuth({
      database: mongodbAdapter(db),
      baseURL:
        process.env.BETTER_AUTH_URL ||
        `http://localhost:${process.env.PORT || 8000}`,
      secret:
        process.env.BETTER_AUTH_SECRET ||
        (process.env.NODE_ENV === "test"
          ? "test-only-better-auth-secret-32-chars-min"
          : undefined),
      trustedOrigins,
      emailAndPassword: {
        enabled: true,
        minPasswordLength: 6,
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
        },
      },
      plugins: [jwt()],
      hooks: {
        before: createAuthMiddleware(async (ctx) => {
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
