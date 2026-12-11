import { createLocalJWKSet, createRemoteJWKSet, errors, jwtVerify } from "jose";
import { ObjectId } from "mongodb";
import { getCollections } from "../config/db.js";
import { AppError } from "../utils/errors.js";
import { validatePasswordStrength } from "../utils/validators.js";

const remoteJwksCache = new Map();

function getRemoteJwks(jwksUrl) {
  if (!remoteJwksCache.has(jwksUrl)) {
    remoteJwksCache.set(jwksUrl, createRemoteJWKSet(new URL(jwksUrl)));
  }
  return remoteJwksCache.get(jwksUrl);
}

async function verifyJwtTokenString(token) {
  const verifyOptions = {};
  if (process.env.JWT_ISSUER) verifyOptions.issuer = process.env.JWT_ISSUER;
  if (process.env.JWT_AUDIENCE) verifyOptions.audience = process.env.JWT_AUDIENCE;

  const explicitJwksBase = process.env.BETTER_AUTH_URL;

  if (explicitJwksBase && process.env.USE_LOCAL_JWKS !== "true") {
    try {
      const origin = new URL(explicitJwksBase);
      if (["http:", "https:"].includes(origin.protocol)) {
        const jwksUrl = new URL("/api/auth/jwks", origin).toString();
        const remoteJwks = getRemoteJwks(jwksUrl);
        return await jwtVerify(token, remoteJwks, verifyOptions);
      }
    } catch (err) {
      if (err instanceof errors.JOSEError) {
        throw err;
      }
      // If remote JWKS endpoint is unreachable (e.g. same-process or test), fall back to DB jwks
    }
  }

  const { jwks } = await getCollections();
  const docs = await jwks.find({}).toArray();
  if (!docs.length) {
    throw new AppError(401, "No JWKS keys available for token verification.");
  }

  const keys = docs
    .map((doc) => {
      if (doc.publicKey) {
        try {
          const parsed =
            typeof doc.publicKey === "string"
              ? JSON.parse(doc.publicKey)
              : doc.publicKey;
          return { ...parsed, kid: parsed.kid || doc.id || String(doc._id) };
        } catch {
          return null;
        }
      }
      return null;
    })
    .filter(Boolean);

  const localJwks = createLocalJWKSet({ keys });
  return await jwtVerify(token, localJwks, verifyOptions);
}

export async function findUserByIdentity(users, payload) {
  const sub = payload?.sub;
  if (sub) {
    if (ObjectId.isValid(sub)) {
      const byObjectId = await users.findOne({ _id: new ObjectId(sub) });
      if (byObjectId) return byObjectId;
    }
    const byStringId = await users.findOne({ id: sub });
    if (byStringId) return byStringId;
  }
  if (payload?.email) {
    return await users.findOne({ email: payload.email });
  }
  return null;
}

export function sanitizeUser(user) {
  const effectivePlan =
    user.subscriptionPlan === "premium" &&
    user.subscriptionExpiresAt &&
    new Date(user.subscriptionExpiresAt) <= new Date()
      ? "free"
      : user.subscriptionPlan || "free";

  return {
    id: String(user._id || user.id),
    name: user.name || "",
    email: user.email,
    image: user.image || null,
    role: user.role || "customer",
    isBlocked: Boolean(user.isBlocked),
    businessName: user.businessName || null,
    bio: user.bio || null,
    location: user.location || null,
    vendorApplicationStatus: user.vendorApplicationStatus || null,
    vendorApplication: user.vendorApplication || null,
    subscriptionPlan: effectivePlan,
    subscriptionExpiresAt: user.subscriptionExpiresAt || null,
    createdAt: user.createdAt || null,
  };
}

export async function verifyToken(req, _res, next) {
  try {
    const authHeader = req.get("authorization");
    const match = authHeader?.match(/^Bearer\s+(.+)$/i);
    if (!match) {
      return next(new AppError(401, "Unauthorized! Missing Bearer token."));
    }

    const token = match[1].trim();
    if (!token) {
      return next(new AppError(401, "Unauthorized! Empty token."));
    }

    let payload;
    try {
      const verified = await verifyJwtTokenString(token);
      payload = verified.payload;
    } catch (err) {
      if (err instanceof AppError) return next(err);
      return next(new AppError(401, "Unauthorized! Invalid or expired token."));
    }

    const { users } = await getCollections();
    const userDoc = await findUserByIdentity(users, payload);
    if (!userDoc) {
      return next(new AppError(401, "Unauthorized! User not found."));
    }

    if (userDoc.isBlocked) {
      return next(new AppError(403, "Your account has been blocked."));
    }

    // Downgrade expired premium subscription automatically
    if (
      userDoc.subscriptionPlan === "premium" &&
      userDoc.subscriptionExpiresAt &&
      new Date(userDoc.subscriptionExpiresAt) <= new Date()
    ) {
      await users.updateOne(
        { _id: userDoc._id },
        { $set: { subscriptionPlan: "free" } }
      );
      userDoc.subscriptionPlan = "free";
    }

    req.auth = payload;
    req.userDoc = userDoc;
    req.user = sanitizeUser(userDoc);
    return next();
  } catch (error) {
    return next(error);
  }
}

export function requireRole(...allowedRoles) {
  return (req, _res, next) => {
    if (!req.user) {
      return next(new AppError(401, "Unauthorized!"));
    }
    if (!allowedRoles.includes(req.user.role)) {
      return next(
        new AppError(
          403,
          `Forbidden! Requires role: ${allowedRoles.join(" or ")}.`
        )
      );
    }
    return next();
  };
}

export const requireAdmin = requireRole("admin");
export const requireVendor = requireRole("vendor");
export const requireCustomer = requireRole("customer");

export function validateSignUpMiddleware(req, res, next) {
  const { name, email, password, role } = req.body || {};

  if (!name || typeof name !== "string" || name.trim().length < 2) {
    return res.status(422).json({
      success: false,
      message: "Name must be at least 2 characters.",
    });
  }

  if (!email || typeof email !== "string" || !email.includes("@")) {
    return res.status(422).json({
      success: false,
      message: "A valid email is required.",
    });
  }

  const passwordError = validatePasswordStrength(password);
  if (passwordError) {
    return res.status(422).json({
      success: false,
      message: passwordError,
    });
  }

  if (role === "admin") {
    return res.status(403).json({
      success: false,
      message: "Public admin registration is not allowed.",
    });
  }

  if (role !== undefined && !["vendor", "customer"].includes(role)) {
    return res.status(422).json({
      success: false,
      message: "Role must be either vendor or customer.",
    });
  }

  return next();
}
