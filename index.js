import "dotenv/config";
import cors from "cors";
import express from "express";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { toNodeHandler } from "better-auth/node";
import { getAuth } from "./src/config/auth.js";
import { connectToMongoDB, getDb } from "./src/config/db.js";
import { assertProductionEnvironment } from "./src/config/environment.js";
import { getTrustedOrigins } from "./src/config/origins.js";
import { configureProxyTrust } from "./src/config/proxy.js";
import { verifyToken } from "./src/middleware/auth.js";
import { authLimiter } from "./src/middleware/rateLimit.js";
import adminRoutes from "./src/routes/admin.routes.js";
import menuItemsRoutes from "./src/routes/menuItems.routes.js";
import ordersRoutes from "./src/routes/orders.routes.js";
import statsRoutes from "./src/routes/stats.routes.js";
import stripeRoutes, { handleStripeWebhook } from "./src/routes/stripe.routes.js";
import uploadRoutes from "./src/routes/upload.routes.js";
import usersRoutes from "./src/routes/users.routes.js";
import { errorHandler, notFoundHandler, sendSuccess } from "./src/utils/errors.js";

export const app = express();
assertProductionEnvironment();
configureProxyTrust(app);

const allowedOrigins = getTrustedOrigins();

app.use(
  cors({
    origin(origin, callback) {
      if (!origin || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }
      return callback(null, false);
    },
    credentials: true,
  })
);

// Stripe webhook MUST receive raw body before express.json()
app.post(
  "/api/stripe/webhook",
  express.raw({ type: "application/json" }),
  handleStripeWebhook
);

// Better Auth routes MUST be mounted before express.json() so it can read the raw stream
app.use("/api/auth", authLimiter, async (req, res, next) => {
  try {
    const auth = await getAuth();
    const handler = toNodeHandler(auth);
    return handler(req, res);
  } catch (err) {
    return next(err);
  }
});

app.use(express.json({ limit: "8mb" }));

app.get("/", (_req, res) => {
  return sendSuccess(
    res,
    { service: "PizzaHub Backend API", status: "running" },
    "PizzaHub API is running."
  );
});

app.get("/api/health", async (_req, res, next) => {
  try {
    const db = await getDb();
    await db.command({ ping: 1 });
    return sendSuccess(
      res,
      { status: "ok", database: db.databaseName },
      "Server and database are healthy."
    );
  } catch (err) {
    return next(err);
  }
});

app.get("/protected", verifyToken, (req, res) => {
  return sendSuccess(res, { user: req.user }, "Authorized!");
});

app.use("/api/users", usersRoutes);
app.use("/api/upload", uploadRoutes);
app.use("/api/menu-items", menuItemsRoutes);
app.use("/api/orders", ordersRoutes);
app.use("/api/admin", adminRoutes);
app.use("/api/stripe", stripeRoutes);
app.use("/api/stats", statsRoutes);

app.use(notFoundHandler);
app.use(errorHandler);

export async function startServer() {
  const port = Number(process.env.PORT || 8000);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("PORT must be an integer between 1 and 65535.");
  }

  await connectToMongoDB();

  return app.listen(port, () => {
    console.log(`PizzaHub server listening on port ${port}`);
  });
}

const isMainModule =
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainModule) {
  startServer().catch((error) => {
    console.error("Failed to start server:", error);
    process.exitCode = 1;
  });
}

export default app;
