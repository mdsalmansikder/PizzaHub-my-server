import "dotenv/config";
import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import express from "express";
import { ipKeyGenerator } from "express-rate-limit";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import Stripe from "stripe";

// Isolate test database BEFORE importing app/db
process.env.NODE_ENV = "test";
process.env.DB_NAME = process.env.TEST_DB_NAME || "a09assairmentdata_test";
process.env.CLIENT_URL = "http://localhost:3000";
process.env.BETTER_AUTH_SECRET =
  process.env.BETTER_AUTH_SECRET || "test-only-better-auth-secret-32-chars-min";
process.env.JWT_ISSUER = "https://auth.test.pizzahub";
process.env.JWT_AUDIENCE = "pizzahub-api";
process.env.GOOGLE_CLIENT_ID = "test-google-client-id";
process.env.GOOGLE_CLIENT_SECRET = "test-google-client-secret";
process.env.STRIPE_WEBHOOK_SECRET = "whsec_test_secret_1234567890";

const { default: app } = await import("../index.js");
const { closeMongoDB, connectToMongoDB, getDb } = await import("../src/config/db.js");
const {
  assertProductionEnvironment,
  getAuthJwtSettings,
} = await import("../src/config/environment.js");
const { getTrustedOrigins, PRODUCTION_CLIENT_ORIGIN } = await import("../src/config/origins.js");
const { configureProxyTrust } = await import("../src/config/proxy.js");
const { authLimiter } = await import("../src/middleware/rateLimit.js");
const { resetAuthInstance } = await import("../src/config/auth.js");

let server;
let baseUrl;
let db;

async function apiFetch(path, options = {}) {
  const res = await fetch(`${baseUrl}${path}`, options);
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = { raw: text };
  }
  return { status: res.status, headers: res.headers, body: json };
}

function dateInUtcDays(daysFromToday) {
  const date = new Date();
  date.setUTCHours(0, 0, 0, 0);
  date.setUTCDate(date.getUTCDate() + daysFromToday);
  return date.toISOString().slice(0, 10);
}

function extractSessionCookie(headers) {
  const setCookie = headers.getSetCookie ? headers.getSetCookie() : [];
  if (setCookie.length > 0) {
    return setCookie.map((c) => c.split(";")[0]).join("; ");
  }
  const single = headers.get("set-cookie");
  return single ? single.split(";")[0] : "";
}

async function signUpAndGetJwt({ name, email, password, role, businessName }) {
  const signUpRes = await apiFetch("/api/auth/sign-up/email", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, email, password, role, businessName }),
  });
  assert.equal(
    signUpRes.status,
    200,
    `Sign up failed for ${email}: ${JSON.stringify(signUpRes.body)}`
  );

  const cookie = extractSessionCookie(signUpRes.headers);
  const tokenRes = await apiFetch("/api/auth/token", {
    method: "GET",
    headers: { Cookie: cookie },
  });
  assert.equal(
    tokenRes.status,
    200,
    `Get token failed for ${email}: ${JSON.stringify(tokenRes.body)}`
  );
  assert.ok(tokenRes.body?.token, "JWT token should be returned");
  return {
    token: tokenRes.body.token,
    user: signUpRes.body.user,
    cookie,
  };
}

describe("PizzaHub Backend API Integration Tests", () => {
  let vendorAuth;
  let vendor2Auth;
  let customerAuth;
  let adminAuth;
  let approvedItemId;
  let approvedItem2Id;
  let pendingItemId;

  before(async () => {
    await connectToMongoDB();
    db = await getDb();
    await db.dropDatabase();
    resetAuthInstance();

    await new Promise((resolve) => {
      server = app.listen(0, "127.0.0.1", () => {
        const addr = server.address();
        baseUrl = `http://127.0.0.1:${addr.port}`;
        process.env.BETTER_AUTH_URL = baseUrl;
        resolve();
      });
    });

    // Attach deterministic Stripe client for checkout & webhook signature tests
    const realStripe = new Stripe("sk_test_dummy_key_for_unit_tests");
    app.locals.stripeClient = {
      checkout: {
        sessions: {
          create: async (params) => ({
            id: "cs_test_session_001",
            url: "https://checkout.stripe.com/pay/cs_test_session_001",
            params,
          }),
        },
      },
      webhooks: realStripe.webhooks,
    };
  });

  after(async () => {
    if (db) {
      await db.dropDatabase();
    }
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
    await closeMongoDB();
  });

  it("checks root and database health endpoints", async () => {
    const root = await apiFetch("/");
    assert.equal(root.status, 200);
    assert.equal(root.body.success, true);

    const health = await apiFetch("/api/health");
    assert.equal(health.status, 200);
    assert.equal(health.body.data.database, process.env.DB_NAME);
  });

  it("allows credentialed CORS preflight from the configured frontend", async () => {
    const response = await apiFetch("/api/auth/sign-in/email", {
      method: "OPTIONS",
      headers: {
        Origin: process.env.CLIENT_URL,
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type",
      },
    });

    assert.equal(response.status, 204);
    assert.equal(
      response.headers.get("access-control-allow-origin"),
      process.env.CLIENT_URL
    );
    assert.equal(response.headers.get("access-control-allow-credentials"), "true");
  });

  it("validates production auth configuration and trusted origins", async () => {
    assert.deepEqual(getAuthJwtSettings({ PORT: "8001" }), {
      baseURL: "http://localhost:8001",
      issuer: "http://localhost:8001",
      audience: "http://localhost:8001",
    });
    assert.deepEqual(
      getAuthJwtSettings({
        BETTER_AUTH_URL: "https://pizza-hub-my-server.vercel.app",
        JWT_ISSUER: "https://issuer.pizzahub.example",
        JWT_AUDIENCE: "pizzahub-api",
      }),
      {
        baseURL: "https://pizza-hub-my-server.vercel.app",
        issuer: "https://issuer.pizzahub.example",
        audience: "pizzahub-api",
      }
    );

    assert.throws(
      () => assertProductionEnvironment({ NODE_ENV: "production" }),
      /MONGODB_URI, BETTER_AUTH_URL, BETTER_AUTH_SECRET/
    );
    assert.throws(
      () =>
        assertProductionEnvironment({
          NODE_ENV: "production",
          MONGODB_URI: "mongodb+srv://example.invalid/db",
          BETTER_AUTH_URL: "http://pizza-hub-my-server.vercel.app",
          BETTER_AUTH_SECRET: "a".repeat(32),
        }),
      /BETTER_AUTH_URL must be a valid HTTPS origin/
    );
    assert.doesNotThrow(() =>
      assertProductionEnvironment({
        NODE_ENV: "production",
        MONGODB_URI: "mongodb+srv://example.invalid/db",
        BETTER_AUTH_URL: "https://pizza-hub-my-server.vercel.app",
        CLIENT_URL: PRODUCTION_CLIENT_ORIGIN,
        BETTER_AUTH_SECRET: "a".repeat(32),
      })
    );
    assert.ok(getTrustedOrigins(true).includes(PRODUCTION_CLIENT_ORIGIN));
    assert.ok(getTrustedOrigins(false).includes("http://localhost:3000"));
  });

  it("enforces password rules and blocks public admin registration", async () => {
    const weakPass = await apiFetch("/api/auth/sign-up/email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Weak User",
        email: "weak@pizzahub.test",
        password: "password",
        role: "customer",
      }),
    });
    assert.equal(weakPass.status, 422);

    const adminSignup = await apiFetch("/api/auth/sign-up/email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Fake Admin",
        email: "fakeadmin@pizzahub.test",
        password: "Password1",
        role: "admin",
      }),
    });
    assert.equal(adminSignup.status, 403);
  });

  it("starts Google OAuth with a state and the Better Auth callback URL", async () => {
    const response = await apiFetch("/api/auth/sign-in/social", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        provider: "google",
        callbackURL: "http://localhost:3000/dashboard",
      }),
    });

    assert.equal(response.status, 200);
    assert.equal(response.body.redirect, true);

    const authorizationUrl = new URL(response.body.url);
    assert.equal(
      authorizationUrl.searchParams.get("redirect_uri"),
      `${baseUrl}/api/auth/callback/google`
    );
    assert.ok(authorizationUrl.searchParams.get("state"));
  });

  it("registers vendor, customer, and promotes an admin securely in DB", async () => {
    vendorAuth = await signUpAndGetJwt({
      name: "Mario Vendor",
      email: "vendor1@pizzahub.test",
      password: "Password1",
      role: "vendor",
      businessName: "Mario Pizza",
    });
    vendor2Auth = await signUpAndGetJwt({
      name: "Luigi Vendor",
      email: "vendor2@pizzahub.test",
      password: "Password1",
      role: "vendor",
      businessName: "Luigi Pizza",
    });
    customerAuth = await signUpAndGetJwt({
      name: "Alice Customer",
      email: "Customer1@PizzaHub.test",
      password: "Password1",
      role: "customer",
    });
    assert.equal(customerAuth.user.email, "customer1@pizzahub.test");
    adminAuth = await signUpAndGetJwt({
      name: "Platform Admin",
      email: "admin@pizzahub.test",
      password: "Password1",
      role: "customer",
    });

    await db
      .collection("users")
      .updateOne(
        { email: "admin@pizzahub.test" },
        { $set: { role: "admin" } }
      );
  });

  it("preserves email/password sign-in and rejects duplicate email registration", async () => {
    const signInResponse = await apiFetch("/api/auth/sign-in/email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "CUSTOMER1@PIZZAHUB.TEST",
        password: "Password1",
      }),
    });

    assert.equal(signInResponse.status, 200);
    assert.equal(signInResponse.body.user.id, customerAuth.user.id);
    assert.ok(extractSessionCookie(signInResponse.headers));

    const userCountBefore = await db
      .collection("users")
      .countDocuments({ email: "customer1@pizzahub.test" });
    const duplicateSignup = await apiFetch("/api/auth/sign-up/email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Duplicate Customer",
        email: "customer1@pizzahub.test",
        password: "Password1",
        role: "customer",
      }),
    });
    const userCountAfter = await db
      .collection("users")
      .countDocuments({ email: "customer1@pizzahub.test" });

    assert.notEqual(duplicateSignup.status, 200);
    assert.equal(userCountAfter, userCountBefore);

    const invalidCredentials = await apiFetch("/api/auth/sign-in/email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "customer1@pizzahub.test",
        password: "IncorrectPassword1",
      }),
    });
    assert.equal(invalidCredentials.status, 401);
  });

  it("rejects missing or invalid JWT tokens with 401", async () => {
    const noToken = await apiFetch("/api/users/me");
    assert.equal(noToken.status, 401);

    const badToken = await apiFetch("/api/users/me", {
      headers: { Authorization: "Bearer invalid.jwt.token" },
    });
    assert.equal(badToken.status, 401);
  });

  it("enforces JWT issuer, audience, and expiration claims", async () => {
    const originalIssuer = process.env.JWT_ISSUER;
    const originalAudience = process.env.JWT_AUDIENCE;

    try {
      process.env.JWT_ISSUER = `${originalIssuer}-wrong`;
      const wrongIssuer = await apiFetch("/protected", {
        headers: { Authorization: `Bearer ${customerAuth.token}` },
      });
      assert.equal(wrongIssuer.status, 401);

      process.env.JWT_ISSUER = originalIssuer;
      process.env.JWT_AUDIENCE = `${originalAudience}-wrong`;
      const wrongAudience = await apiFetch("/protected", {
        headers: { Authorization: `Bearer ${customerAuth.token}` },
      });
      assert.equal(wrongAudience.status, 401);

      process.env.JWT_AUDIENCE = originalAudience;
      const { publicKey, privateKey } = await generateKeyPair("EdDSA");
      const kid = "api-test-expired-jwt";
      const publicJwk = await exportJWK(publicKey);
      await db.collection("jwks").insertOne({
        id: kid,
        publicKey: JSON.stringify({
          ...publicJwk,
          alg: "EdDSA",
          use: "sig",
          kid,
        }),
        privateKey: "",
        alg: "EdDSA",
        createdAt: new Date(),
      });

      try {
        const expiredToken = await new SignJWT({})
          .setProtectedHeader({ alg: "EdDSA", kid })
          .setIssuer(originalIssuer)
          .setAudience(originalAudience)
          .setSubject(customerAuth.user.id)
          .setExpirationTime(Math.floor(Date.now() / 1000) - 30)
          .sign(privateKey);
        const expired = await apiFetch("/protected", {
          headers: { Authorization: `Bearer ${expiredToken}` },
        });
        assert.equal(expired.status, 401);
      } finally {
        await db.collection("jwks").deleteOne({ id: kid });
      }
    } finally {
      process.env.JWT_ISSUER = originalIssuer;
      process.env.JWT_AUDIENCE = originalAudience;
    }
  });

  it("prevents users from modifying role or subscription via profile update", async () => {
    const forbiddenRole = await apiFetch("/api/users/me", {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${customerAuth.token}`,
      },
      body: JSON.stringify({ role: "admin" }),
    });
    assert.equal(forbiddenRole.status, 403);

    // Better Auth's own update-user endpoint must not allow role escalation either
    const betterAuthEscalation = await apiFetch("/api/auth/update-user", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: customerAuth.cookie,
      },
      body: JSON.stringify({ role: "admin" }),
    });
    assert.equal(betterAuthEscalation.status, 403);
    const unchangedCustomer = await db
      .collection("users")
      .findOne({ email: customerAuth.user.email });
    assert.equal(unchangedCustomer.role, "customer");

    const forbiddenPlan = await apiFetch("/api/users/me", {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${vendorAuth.token}`,
      },
      body: JSON.stringify({ subscriptionPlan: "premium" }),
    });
    assert.equal(forbiddenPlan.status, 403);

    const validUpdate = await apiFetch("/api/users/me", {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${vendorAuth.token}`,
      },
      body: JSON.stringify({ name: "Mario Rossi", businessName: "Mario's Oven" }),
    });
    assert.equal(validUpdate.status, 200);
    assert.equal(validUpdate.body.data.user.name, "Mario Rossi");
  });

  it("enforces vendor menu CRUD, ownership, and Free plan 3-item limit", async () => {
    const customerCreate = await apiFetch("/api/menu-items", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${customerAuth.token}`,
      },
      body: JSON.stringify({
        itemName: "Test Pizza",
        category: "Classic",
        description: "Delicious pizza",
        price: 12,
        location: "Dhaka",
        images: ["https://i.ibb.co/test/pizza.jpg"],
      }),
    });
    assert.equal(customerCreate.status, 403);

    const createItem = (name, price, category = "Classic", location = "Dhaka") =>
      apiFetch("/api/menu-items", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${vendorAuth.token}`,
        },
        body: JSON.stringify({
          itemName: name,
          category,
          description: `Freshly baked ${name} pizza`,
          price,
          location,
          images: ["https://i.ibb.co/test/pizza.jpg"],
        }),
      });

    const item1 = await createItem("Margherita", 10.5, "Classic", "Dhaka");
    const item2 = await createItem("Pepperoni", 18.0, "Meat", "Chattogram");
    const item3 = await createItem("Veggie Supreme", 14.0, "Veggie", "Dhaka");
    assert.equal(item1.status, 201);
    assert.equal(item2.status, 201);
    assert.equal(item3.status, 201);
    assert.equal(item1.body.data.item.status, "pending");

    approvedItemId = item1.body.data.item._id;
    approvedItem2Id = item2.body.data.item._id;
    pendingItemId = item3.body.data.item._id;

    // 4th item must be blocked by Free plan limit
    const item4 = await createItem("Four Cheese", 16.0);
    assert.equal(item4.status, 403);

    // Vendor cannot self-approve
    const selfApprove = await apiFetch(`/api/menu-items/${approvedItemId}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${vendorAuth.token}`,
      },
      body: JSON.stringify({ status: "approved" }),
    });
    assert.equal(selfApprove.status, 403);

    // Other vendor cannot modify
    const otherVendorEdit = await apiFetch(`/api/menu-items/${approvedItemId}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${vendor2Auth.token}`,
      },
      body: JSON.stringify({ itemName: "Hacked" }),
    });
    assert.equal(otherVendorEdit.status, 403);

    // Vendor can deactivate a listing and resubmit it by editing content
    const deactivateRes = await apiFetch(`/api/menu-items/${pendingItemId}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${vendorAuth.token}`,
      },
      body: JSON.stringify({ status: "inactive" }),
    });
    assert.equal(deactivateRes.status, 200);
    assert.equal(deactivateRes.body.data.item.status, "inactive");

    const resubmitRes = await apiFetch(`/api/menu-items/${pendingItemId}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${vendorAuth.token}`,
      },
      body: JSON.stringify({ description: "Updated veggie recipe for review" }),
    });
    assert.equal(resubmitRes.status, 200);
    assert.equal(resubmitRes.body.data.item.status, "pending");
  });

  it("allows admin to approve menu items and browse with search, filter, sort, pagination", async () => {
    const nonAdminApprove = await apiFetch(
      `/api/admin/menu-items/${approvedItemId}/status`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${vendorAuth.token}`,
        },
        body: JSON.stringify({ status: "approved" }),
      }
    );
    assert.equal(nonAdminApprove.status, 403);

    const approve1 = await apiFetch(
      `/api/admin/menu-items/${approvedItemId}/status`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminAuth.token}`,
        },
        body: JSON.stringify({ status: "approved" }),
      }
    );
    const approve2 = await apiFetch(
      `/api/admin/menu-items/${approvedItem2Id}/status`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminAuth.token}`,
        },
        body: JSON.stringify({ status: "approved" }),
      }
    );
    assert.equal(approve1.status, 200);
    assert.equal(approve2.status, 200);

    // Public browse only sees 2 approved items (not the 3rd pending item)
    const browseAsc = await apiFetch("/api/menu-items?sort=price_asc&limit=10");
    assert.equal(browseAsc.status, 200);
    assert.equal(browseAsc.body.data.items.length, 2);
    assert.equal(browseAsc.body.data.items[0].itemName, "Margherita");

    const browseDesc = await apiFetch("/api/menu-items?sort=price_desc");
    assert.equal(browseDesc.body.data.items[0].itemName, "Pepperoni");

    const searchRes = await apiFetch(
      "/api/menu-items?search=Margherita&category=Classic&location=Dhaka"
    );
    assert.equal(searchRes.body.data.items.length, 1);

    // Material edits to an approved listing require a fresh admin review
    const editApproved = await apiFetch(`/api/menu-items/${approvedItemId}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${vendorAuth.token}`,
      },
      body: JSON.stringify({ price: 11.25 }),
    });
    assert.equal(editApproved.status, 200);
    assert.equal(editApproved.body.data.item.status, "pending");

    const browseAfterEdit = await apiFetch("/api/menu-items?limit=10");
    assert.equal(browseAfterEdit.body.data.items.length, 1);

    const reapprove = await apiFetch(
      `/api/admin/menu-items/${approvedItemId}/status`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminAuth.token}`,
        },
        body: JSON.stringify({ status: "approved" }),
      }
    );
    assert.equal(reapprove.status, 200);

    const browseAfterReapprove = await apiFetch("/api/menu-items?limit=10");
    assert.equal(browseAfterReapprove.body.data.items.length, 2);
  });

  it("keeps menu browsing public while rejecting guest and vendor order creation", async () => {
    // Guests can browse the featured listing and read item details anonymously.
    const publicFeatured = await apiFetch("/api/menu-items?featured=true&limit=10");
    assert.equal(publicFeatured.status, 200);
    assert.ok(Array.isArray(publicFeatured.body.data.items));

    const publicItem = await apiFetch(`/api/menu-items/${approvedItemId}`);
    assert.equal(publicItem.status, 200);
    assert.equal(publicItem.body.data.item._id, approvedItemId);

    // Ordering is a customer-only API and cannot be reached without a token.
    const guestOrder = await apiFetch("/api/orders", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        itemId: approvedItemId,
        deliveryDate: dateInUtcDays(7),
        deliveryAddress: "Guest Order Road, Dhaka",
      }),
    });
    assert.equal(guestOrder.status, 401);

    // A vendor account can browse, but cannot use the customer ordering API.
    const vendorOrder = await apiFetch("/api/orders", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${vendorAuth.token}`,
      },
      body: JSON.stringify({
        itemId: approvedItemId,
        deliveryDate: dateInUtcDays(7),
        deliveryAddress: "Vendor Order Road, Dhaka",
      }),
    });
    assert.equal(vendorOrder.status, 403);
  });

  it("enforces order creation, anti-self-order, cancel, and vendor accept/reject", async () => {
    // Vendor cannot place customer order
    const vendorOrder = await apiFetch("/api/orders", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${vendorAuth.token}`,
      },
      body: JSON.stringify({
        itemId: approvedItemId,
        deliveryDate: dateInUtcDays(8),
        deliveryAddress: "123 Pizza St, Dhaka",
      }),
    });
    assert.equal(vendorOrder.status, 403);

    // Customer cannot order unapproved item
    const pendingOrder = await apiFetch("/api/orders", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${customerAuth.token}`,
      },
      body: JSON.stringify({
        itemId: pendingItemId,
        deliveryDate: dateInUtcDays(8),
        deliveryAddress: "123 Pizza St, Dhaka",
      }),
    });
    assert.equal(pendingOrder.status, 404);

    const pastDateOrder = await apiFetch("/api/orders", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${customerAuth.token}`,
      },
      body: JSON.stringify({
        itemId: approvedItemId,
        deliveryDate: dateInUtcDays(-1),
        deliveryAddress: "123 Pizza St, Dhaka",
      }),
    });
    assert.equal(pastDateOrder.status, 422);

    // Customer places valid order 1 and cancels it
    const order1 = await apiFetch("/api/orders", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${customerAuth.token}`,
      },
      body: JSON.stringify({
        itemId: approvedItemId,
        deliveryDate: dateInUtcDays(8),
        deliveryAddress: "123 Pizza St, Dhaka",
        message: "Extra cheese",
      }),
    });
    assert.equal(order1.status, 201);
    const order1Id = order1.body.data.order._id;

    const cancel1 = await apiFetch(`/api/orders/${order1Id}/cancel`, {
      method: "PATCH",
      headers: { Authorization: `Bearer ${customerAuth.token}` },
    });
    assert.equal(cancel1.status, 200);
    assert.equal(cancel1.body.data.order.status, "cancelled");

    // Cannot cancel again
    const cancelAgain = await apiFetch(`/api/orders/${order1Id}/cancel`, {
      method: "PATCH",
      headers: { Authorization: `Bearer ${customerAuth.token}` },
    });
    assert.equal(cancelAgain.status, 409);

    // Customer places order 2 -> Vendor accepts it
    const order2 = await apiFetch("/api/orders", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${customerAuth.token}`,
      },
      body: JSON.stringify({
        itemId: approvedItem2Id,
        deliveryDate: dateInUtcDays(9),
        deliveryAddress: "456 Pasta Ave, Dhaka",
      }),
    });
    const order2Id = order2.body.data.order._id;

    // Wrong vendor cannot accept
    const wrongVendor = await apiFetch(`/api/orders/${order2Id}/status`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${vendor2Auth.token}`,
      },
      body: JSON.stringify({ status: "accepted" }),
    });
    assert.equal(wrongVendor.status, 403);

    const accept2 = await apiFetch(`/api/orders/${order2Id}/status`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${vendorAuth.token}`,
      },
      body: JSON.stringify({ status: "accepted" }),
    });
    assert.equal(accept2.status, 200);
    assert.equal(accept2.body.data.order.status, "accepted");

    // Accepted order cannot be cancelled
    const cancelAccepted = await apiFetch(`/api/orders/${order2Id}/cancel`, {
      method: "PATCH",
      headers: { Authorization: `Bearer ${customerAuth.token}` },
    });
    assert.equal(cancelAccepted.status, 409);
  });

  it("blocks and unblocks user access properly", async () => {
    const blockRes = await apiFetch(
      `/api/admin/users/${customerAuth.user.id}/block`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminAuth.token}`,
        },
        body: JSON.stringify({ isBlocked: true }),
      }
    );
    assert.equal(blockRes.status, 200);

    const blockedAccess = await apiFetch("/api/users/me", {
      headers: { Authorization: `Bearer ${customerAuth.token}` },
    });
    assert.equal(blockedAccess.status, 403);

    await apiFetch(`/api/admin/users/${customerAuth.user.id}/block`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminAuth.token}`,
      },
      body: JSON.stringify({ isBlocked: false }),
    });

    // Blocked vendors must disappear from the public marketplace and stop
    // receiving new orders.
    const blockVendorRes = await apiFetch(
      `/api/admin/users/${vendorAuth.user.id}/block`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminAuth.token}`,
        },
        body: JSON.stringify({ isBlocked: true }),
      }
    );
    assert.equal(blockVendorRes.status, 200);

    const vendorBlockedAccess = await apiFetch("/api/users/me", {
      headers: { Authorization: `Bearer ${vendorAuth.token}` },
    });
    assert.equal(vendorBlockedAccess.status, 403);

    const browseWhileBlocked = await apiFetch("/api/menu-items?limit=10");
    assert.equal(browseWhileBlocked.body.data.items.length, 0);

    const blockedVendorOrder = await apiFetch("/api/orders", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${customerAuth.token}`,
      },
      body: JSON.stringify({
        itemId: approvedItem2Id,
        deliveryDate: dateInUtcDays(18),
        deliveryAddress: "789 Blocked Vendor Rd, Dhaka",
      }),
    });
    assert.equal(blockedVendorOrder.status, 404);

    await apiFetch(`/api/admin/users/${vendorAuth.user.id}/block`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminAuth.token}`,
      },
      body: JSON.stringify({ isBlocked: false }),
    });

    const browseAfterUnblock = await apiFetch("/api/menu-items?limit=10");
    assert.equal(browseAfterUnblock.body.data.items.length, 2);
  });

  it("rejects malformed ImgBB upload requests", async () => {
    const badUpload = await apiFetch("/api/upload/image", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${vendorAuth.token}`,
      },
      body: JSON.stringify({ imageBase64: "not-valid-base64!!!" }),
    });
    assert.ok([422, 500].includes(badUpload.status));
  });

  it("handles Stripe checkout, invalid webhook rejection, verified webhook & idempotency", async () => {
    // Customer cannot create vendor subscription checkout
    const customerCheckout = await apiFetch(
      "/api/stripe/create-checkout-session",
      {
        method: "POST",
        headers: { Authorization: `Bearer ${customerAuth.token}` },
      }
    );
    assert.equal(customerCheckout.status, 403);

    // Vendor creates checkout session
    const vendorCheckout = await apiFetch(
      "/api/stripe/create-checkout-session",
      {
        method: "POST",
        headers: { Authorization: `Bearer ${vendorAuth.token}` },
      }
    );
    assert.equal(vendorCheckout.status, 201);
    assert.equal(vendorCheckout.body.data.sessionId, "cs_test_session_001");

    // Invalid webhook signature rejected
    const invalidSig = await apiFetch("/api/stripe/webhook", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "stripe-signature": "t=123,v1=invalid",
      },
      body: JSON.stringify({ id: "evt_bad" }),
    });
    assert.equal(invalidSig.status, 400);

    // Valid signed webhook activates Premium and saves transaction
    const payloadString = JSON.stringify({
      id: "evt_test_checkout_001",
      type: "checkout.session.completed",
      data: {
        object: {
          id: "cs_test_session_001",
          mode: "subscription",
          payment_status: "paid",
          status: "complete",
          amount_total: 1999,
          currency: "usd",
          subscription: "sub_test_001",
          client_reference_id: vendorAuth.user.id,
          metadata: { vendorId: vendorAuth.user.id, plan: "premium" },
        },
      },
    });

    const realStripe = new Stripe("sk_test_dummy_key_for_unit_tests");
    const validSig = realStripe.webhooks.generateTestHeaderString({
      payload: payloadString,
      secret: process.env.STRIPE_WEBHOOK_SECRET,
    });

    const validWebhook = await apiFetch("/api/stripe/webhook", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "stripe-signature": validSig,
      },
      body: payloadString,
    });
    assert.equal(validWebhook.status, 200);
    assert.equal(validWebhook.body.received, true);

    // Duplicate webhook is ignored idempotently
    const dupWebhook = await apiFetch("/api/stripe/webhook", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "stripe-signature": validSig,
      },
      body: payloadString,
    });
    assert.equal(dupWebhook.status, 200);
    assert.equal(dupWebhook.body.duplicate, true);

    // Premium vendor can now create a 4th menu item
    const item4 = await apiFetch("/api/menu-items", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${vendorAuth.token}`,
      },
      body: JSON.stringify({
        itemName: "Truffle Premium Pizza",
        category: "Gourmet",
        description: "Black truffle and mozzarella",
        price: 29.99,
        location: "Dhaka",
        images: ["https://i.ibb.co/test/truffle.jpg"],
      }),
    });
    assert.equal(item4.status, 201);
  });

  it("returns real aggregation statistics for admin, vendor, and customer", async () => {
    const [adminStats, vendorStats, customerStats] = await Promise.all([
      apiFetch("/api/stats/admin", {
        headers: { Authorization: `Bearer ${adminAuth.token}` },
      }),
      apiFetch("/api/stats/vendor", {
        headers: { Authorization: `Bearer ${vendorAuth.token}` },
      }),
      apiFetch("/api/stats/customer", {
        headers: { Authorization: `Bearer ${customerAuth.token}` },
      }),
    ]);

    assert.equal(adminStats.status, 200);
    assert.equal(adminStats.body.data.totalUsers, 4);
    assert.equal(adminStats.body.data.totalMenuItems, 4);
    assert.equal(adminStats.body.data.totalTransactions, 1);

    assert.equal(vendorStats.status, 200);
    assert.equal(vendorStats.body.data.subscriptionPlan, "premium");

    assert.equal(customerStats.status, 200);
    assert.equal(customerStats.body.data.totalOrders, 2);
  });

  it("supports multi-vendor profiles, availability toggling, discounts, and full order lifecycle", async () => {
    // Second independent vendor (e.g. platform owner or partner kitchen) registers
    const ownerVendorAuth = await signUpAndGetJwt({
      name: "Owner Kitchen",
      email: "owner.kitchen@pizzahub.test",
      password: "Password123",
      role: "vendor",
      businessName: "Owner Wood-Fired Kitchen",
    });
    assert.equal(ownerVendorAuth.user.role, "vendor");

    // Update ownerVendor profile with bio & location
    const profileUpdate = await apiFetch("/api/users/me", {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${ownerVendorAuth.token}`,
      },
      body: JSON.stringify({
        location: "Gulshan, Dhaka",
        bio: "Independent owner kitchen baking fresh sourdough pizzas.",
      }),
    });
    assert.equal(profileUpdate.status, 200);
    assert.equal(profileUpdate.body.data.user.location, "Gulshan, Dhaka");

    // OwnerVendor creates a discounted featured pizza
    const v2ItemRes = await apiFetch("/api/menu-items", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${ownerVendorAuth.token}`,
      },
      body: JSON.stringify({
        itemName: "Owner Special Diavola",
        category: "Spicy",
        description: "Spicy salami, fresh mozzarella, chili honey",
        price: 20,
        location: "Gulshan",
        images: ["https://i.ibb.co/test/diavola.jpg"],
        isAvailable: true,
        discountPercent: 20,
        isFeatured: true,
      }),
    });
    assert.equal(v2ItemRes.status, 201);
    const v2ItemId = v2ItemRes.body.data.item._id;

    // Admin approves OwnerVendor's pizza
    const approveRes = await apiFetch(`/api/admin/menu-items/${v2ItemId}/status`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminAuth.token}`,
      },
      body: JSON.stringify({ status: "approved" }),
    });
    assert.equal(approveRes.status, 200);

    // Public vendor profile returns vendor info + available pizza
    const vendorProfile = await apiFetch(`/api/users/vendors/${ownerVendorAuth.user.id}`);
    assert.equal(vendorProfile.status, 200);
    assert.equal(vendorProfile.body.data.vendor.businessName, "Owner Wood-Fired Kitchen");
    assert.equal(vendorProfile.body.data.items.length, 1);

    // Toggling availability to false hides it from public marketplace
    const toggleOff = await apiFetch(`/api/menu-items/${v2ItemId}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${ownerVendorAuth.token}`,
      },
      body: JSON.stringify({ isAvailable: false }),
    });
    assert.equal(toggleOff.status, 200);

    const hiddenCheck = await apiFetch(`/api/menu-items/${v2ItemId}`);
    assert.equal(hiddenCheck.status, 404);

    // Toggle back to available
    const toggleOn = await apiFetch(`/api/menu-items/${v2ItemId}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${ownerVendorAuth.token}`,
      },
      body: JSON.stringify({ isAvailable: true }),
    });
    assert.equal(toggleOn.status, 200);

    // Customer orders OwnerVendor's discounted pizza (20% off $20 = $16)
    const orderRes = await apiFetch("/api/orders", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${customerAuth.token}`,
      },
      body: JSON.stringify({
        itemId: v2ItemId,
        deliveryDate: dateInUtcDays(14),
        deliveryAddress: "Road 11, Banani, Dhaka",
        message: "Extra crispy please",
      }),
    });
    assert.equal(orderRes.status, 201);
    const mvOrder = orderRes.body.data.order;
    assert.equal(mvOrder.vendorId, ownerVendorAuth.user.id);
    assert.equal(mvOrder.itemName, "Owner Special Diavola");
    assert.equal(mvOrder.itemPrice, 16);

    // Vendor1 cannot see or update OwnerVendor's order
    const v1Forbidden = await apiFetch(`/api/orders/${mvOrder._id}/status`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${vendorAuth.token}`,
      },
      body: JSON.stringify({ status: "accepted" }),
    });
    assert.equal(v1Forbidden.status, 403);

    // OwnerVendor receives the order and moves it through accept -> preparing -> out_for_delivery -> delivered
    const v2Orders = await apiFetch("/api/orders/vendor-orders", {
      headers: { Authorization: `Bearer ${ownerVendorAuth.token}` },
    });
    assert.equal(v2Orders.status, 200);
    assert.ok(v2Orders.body.data.orders.some((o) => o._id === mvOrder._id));

    for (const nextStatus of ["accepted", "preparing", "out_for_delivery", "delivered"]) {
      const stepRes = await apiFetch(`/api/orders/${mvOrder._id}/status`, {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${ownerVendorAuth.token}`,
        },
        body: JSON.stringify({ status: nextStatus }),
      });
      assert.equal(stepRes.status, 200);
      assert.equal(stepRes.body.data.order.status, nextStatus);
    }
  });

  it("allows a customer to apply for vendor status and admin to approve it", async () => {
    const applicantAuth = await signUpAndGetJwt({
      name: "Applicant Chef",
      email: "applicant@pizzahub.test",
      password: "Password123",
      role: "customer",
    });

    const applyRes = await apiFetch("/api/users/vendor-apply", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${applicantAuth.token}`,
      },
      body: JSON.stringify({
        businessName: "Applicant Oven",
        location: "Dhanmondi, Dhaka",
        bio: "Fresh artisan pies",
      }),
    });
    assert.equal(applyRes.status, 201);
    assert.equal(applyRes.body.data.user.vendorApplicationStatus, "pending");

    // Duplicate pending application is rejected with 409
    const dupApply = await apiFetch("/api/users/vendor-apply", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${applicantAuth.token}`,
      },
      body: JSON.stringify({
        businessName: "Applicant Oven",
        location: "Dhanmondi, Dhaka",
      }),
    });
    assert.equal(dupApply.status, 409);

    // Non-admin cannot review applications
    const nonAdminReview = await apiFetch(
      `/api/admin/users/${applicantAuth.user.id}/vendor-application`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${vendorAuth.token}`,
        },
        body: JSON.stringify({ status: "approved" }),
      }
    );
    assert.equal(nonAdminReview.status, 403);

    // Admin approves the application
    const approveRes = await apiFetch(
      `/api/admin/users/${applicantAuth.user.id}/vendor-application`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminAuth.token}`,
        },
        body: JSON.stringify({ status: "approved" }),
      }
    );
    assert.equal(approveRes.status, 200);
    assert.equal(approveRes.body.data.user.role, "vendor");
    assert.equal(approveRes.body.data.user.vendorApplicationStatus, "approved");

    // Applications can only be reviewed once
    const reReview = await apiFetch(
      `/api/admin/users/${applicantAuth.user.id}/vendor-application`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminAuth.token}`,
        },
        body: JSON.stringify({ status: "rejected" }),
      }
    );
    assert.equal(reReview.status, 409);

    // Users without a pending application cannot be approved
    const noPendingReview = await apiFetch(
      `/api/admin/users/${customerAuth.user.id}/vendor-application`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminAuth.token}`,
        },
        body: JSON.stringify({ status: "approved" }),
      }
    );
    assert.equal(noPendingReview.status, 409);

    // Admin accounts cannot be converted by the vendor-application flow
    const adminTargetReview = await apiFetch(
      `/api/admin/users/${adminAuth.user.id}/vendor-application`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminAuth.token}`,
        },
        body: JSON.stringify({ status: "rejected" }),
      }
    );
    assert.equal(adminTargetReview.status, 403);
  });

  it("blocks duplicate active orders, non-customer orders, non-vendor Stripe sessions, and expired premium", async () => {
    // 1. Admin cannot place a customer order
    const adminOrder = await apiFetch("/api/orders", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminAuth.token}`,
      },
      body: JSON.stringify({
        itemId: approvedItemId,
        deliveryDate: dateInUtcDays(16),
        deliveryAddress: "Admin HQ, Dhaka",
      }),
    });
    assert.equal(adminOrder.status, 403);

    // 2. Customer places an order, then duplicate active order for same item & date is blocked (409)
    const firstOrder = await apiFetch("/api/orders", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${customerAuth.token}`,
      },
      body: JSON.stringify({
        itemId: approvedItemId,
        deliveryDate: dateInUtcDays(17),
        deliveryAddress: "House 5, Road 2, Dhaka",
      }),
    });
    assert.equal(firstOrder.status, 201);

    const dupOrder = await apiFetch("/api/orders", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${customerAuth.token}`,
      },
      body: JSON.stringify({
        itemId: approvedItemId,
        deliveryDate: dateInUtcDays(17),
        deliveryAddress: "House 5, Road 2, Dhaka",
      }),
    });
    assert.equal(dupOrder.status, 409);

    // 3. Customer and Admin cannot create Vendor Stripe checkout sessions
    const custCheckout = await apiFetch("/api/stripe/create-checkout-session", {
      method: "POST",
      headers: { Authorization: `Bearer ${customerAuth.token}` },
    });
    assert.equal(custCheckout.status, 403);

    const adminCheckout = await apiFetch("/api/stripe/create-checkout-session", {
      method: "POST",
      headers: { Authorization: `Bearer ${adminAuth.token}` },
    });
    assert.equal(adminCheckout.status, 403);

    // 4. Failed payment webhook downgrades vendor to free
    const { ObjectId } = await import("mongodb");
    await db.collection("users").updateOne(
      { _id: new ObjectId(vendorAuth.user.id) },
      { $set: { stripeSubscriptionId: "sub_test_fail_123" } }
    );
    const failPayload = JSON.stringify({
      id: "evt_test_failed_1",
      type: "invoice.payment_failed",
      data: { object: { subscription: "sub_test_fail_123", currency: "usd" } },
    });
    const realStripe = new Stripe("sk_test_dummy_key_for_unit_tests");
    const failSig = realStripe.webhooks.generateTestHeaderString({
      payload: failPayload,
      secret: process.env.STRIPE_WEBHOOK_SECRET,
    });
    const failWebhookRes = await apiFetch("/api/stripe/webhook", {
      method: "POST",
      headers: { "Content-Type": "application/json", "stripe-signature": failSig },
      body: failPayload,
    });
    assert.equal(failWebhookRes.status, 200);

    const meAfterFail = await apiFetch("/api/users/me", {
      headers: { Authorization: `Bearer ${vendorAuth.token}` },
    });
    assert.equal(meAfterFail.body.data.user.subscriptionPlan, "free");

    // 4b. Current Stripe API invoice shape (parent.subscription_details) renews premium
    const renewPayload = JSON.stringify({
      id: "evt_test_renewed_1",
      type: "invoice.payment_succeeded",
      data: {
        object: {
          id: "in_test_renewed_1",
          parent: {
            type: "subscription_details",
            subscription_details: { subscription: "sub_test_fail_123" },
          },
          amount_paid: 1999,
          currency: "usd",
        },
      },
    });
    const renewSig = realStripe.webhooks.generateTestHeaderString({
      payload: renewPayload,
      secret: process.env.STRIPE_WEBHOOK_SECRET,
    });
    const renewWebhookRes = await apiFetch("/api/stripe/webhook", {
      method: "POST",
      headers: { "Content-Type": "application/json", "stripe-signature": renewSig },
      body: renewPayload,
    });
    assert.equal(renewWebhookRes.status, 200);

    const meAfterRenew = await apiFetch("/api/users/me", {
      headers: { Authorization: `Bearer ${vendorAuth.token}` },
    });
    assert.equal(meAfterRenew.body.data.user.subscriptionPlan, "premium");

    // 5. Expired premium subscription is automatically downgraded on verifyToken
    await db.collection("users").updateOne(
      { _id: new ObjectId(vendorAuth.user.id) },
      {
        $set: {
          subscriptionPlan: "premium",
          subscriptionExpiresAt: new Date(Date.now() - 60 * 60 * 1000),
        },
      }
    );
    const meExpired = await apiFetch("/api/users/me", {
      headers: { Authorization: `Bearer ${vendorAuth.token}` },
    });
    assert.equal(meExpired.body.data.user.subscriptionPlan, "free");
  });

  it("enforces the Free plan limit when resubmitting an inactive item", async () => {
    const limitedVendor = await signUpAndGetJwt({
      name: "Limited Vendor",
      email: "limited-vendor@pizzahub.test",
      password: "Password1",
      role: "vendor",
      businessName: "Limited Oven",
    });

    const createItem = (name) =>
      apiFetch("/api/menu-items", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${limitedVendor.token}`,
        },
        body: JSON.stringify({
          itemName: name,
          category: "Classic",
          description: `Fresh ${name} pizza`,
          price: 9.5,
          location: "Dhaka",
          images: ["https://i.ibb.co/test/pizza.jpg"],
        }),
      });

    await createItem("Limit One");
    await createItem("Limit Two");
    const third = await createItem("Limit Three");
    assert.equal(third.status, 201);

    // Deactivate the third item to free a slot, then use that slot
    const thirdId = third.body.data.item._id;
    const deactivate = await apiFetch(`/api/menu-items/${thirdId}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${limitedVendor.token}`,
      },
      body: JSON.stringify({ status: "inactive" }),
    });
    assert.equal(deactivate.body.data.item.status, "inactive");

    const fourth = await createItem("Limit Four");
    assert.equal(fourth.status, 201);

    // Resubmitting the inactive item would exceed the 3 active/pending limit
    const resubmit = await apiFetch(`/api/menu-items/${thirdId}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${limitedVendor.token}`,
      },
      body: JSON.stringify({ description: "Resubmitted description for review" }),
    });
    assert.equal(resubmit.status, 403);

    const inactiveItems = await apiFetch(
      "/api/menu-items/vendor/my-items?status=inactive",
      { headers: { Authorization: `Bearer ${limitedVendor.token}` } }
    );
    assert.ok(
      inactiveItems.body.data.items.some(
        (item) => item._id === thirdId && item.status === "inactive"
      )
    );
  });

  it("places a multi-vendor cart order with server-side prices and vendor visibility", async () => {
    // Give the second vendor an approved item so the cart spans two vendors.
    const cartItemRes = await apiFetch("/api/menu-items", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${vendor2Auth.token}`,
      },
      body: JSON.stringify({
        itemName: "Cart Combo Calzone",
        category: "Classic",
        description: "A cheese-stuffed calzone for cart integration testing",
        price: 12.5,
        location: "Chattogram",
        images: ["https://i.ibb.co/test/calzone.jpg"],
      }),
    });
    assert.equal(cartItemRes.status, 201);
    const cartItemId = cartItemRes.body.data.item._id;

    const approveCartItem = await apiFetch(
      `/api/admin/menu-items/${cartItemId}/status`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminAuth.token}`,
        },
        body: JSON.stringify({ status: "approved" }),
      }
    );
    assert.equal(approveCartItem.status, 200);

    // Reject invalid quantities before touching the database.
    const zeroQuantity = await apiFetch("/api/orders", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${customerAuth.token}`,
      },
      body: JSON.stringify({
        items: [{ itemId: cartItemId, quantity: 0 }],
        deliveryDate: dateInUtcDays(21),
        deliveryAddress: "99 Cart Validation Road, Dhaka",
      }),
    });
    assert.equal(zeroQuantity.status, 422);

    // Pending/unapproved items can never be ordered from a cart.
    const pendingCartItem = await apiFetch("/api/orders", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${customerAuth.token}`,
      },
      body: JSON.stringify({
        items: [{ itemId: pendingItemId, quantity: 1 }],
        deliveryDate: dateInUtcDays(21),
        deliveryAddress: "99 Cart Validation Road, Dhaka",
      }),
    });
    assert.equal(pendingCartItem.status, 404);

    const cartOrder = await apiFetch("/api/orders", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${customerAuth.token}`,
      },
      body: JSON.stringify({
        items: [
          { itemId: approvedItemId, quantity: 2, itemPrice: 0.01 },
          { itemId: cartItemId, quantity: 3, itemPrice: 0.01 },
        ],
        deliveryDate: dateInUtcDays(21),
        deliveryAddress: "99 Cart Checkout Road, Dhaka",
        message: "Ring the bell twice",
      }),
    });
    assert.equal(cartOrder.status, 201);

    const cartResponse = cartOrder.body.data;
    assert.equal(cartResponse.orders.length, 2);
    assert.ok(cartResponse.orderGroupId);
    assert.equal(cartResponse.total, 60);

    const vendor1Order = cartResponse.orders.find(
      (order) => order.vendorId === vendorAuth.user.id
    );
    const vendor2Order = cartResponse.orders.find(
      (order) => order.vendorId === vendor2Auth.user.id
    );
    assert.ok(vendor1Order);
    assert.ok(vendor2Order);
    assert.equal(vendor1Order.items[0].quantity, 2);
    assert.equal(vendor1Order.items[0].itemPrice, 11.25);
    assert.equal(vendor1Order.total, 22.5);
    assert.equal(vendor2Order.items[0].quantity, 3);
    assert.equal(vendor2Order.items[0].itemPrice, 12.5);
    assert.equal(vendor2Order.total, 37.5);
    assert.equal(vendor1Order.status, "pending");
    assert.match(vendor1Order.orderNumber, /^PH-/);

    // Both grouped orders are persisted in MongoDB with the same checkout group.
    const savedOrders = await db
      .collection("orders")
      .find({ orderGroupId: cartResponse.orderGroupId })
      .toArray();
    assert.equal(savedOrders.length, 2);
    assert.ok(savedOrders.every((order) => order.status === "pending"));

    // Customer and both vendors see their own part of the order.
    const myOrders = await apiFetch("/api/orders/my-orders", {
      headers: { Authorization: `Bearer ${customerAuth.token}` },
    });
    assert.equal(myOrders.status, 200);
    assert.ok(
      cartResponse.orderIds.every((orderId) =>
        myOrders.body.data.orders.some((order) => order._id === orderId)
      )
    );

    const vendor1Orders = await apiFetch("/api/orders/vendor-orders", {
      headers: { Authorization: `Bearer ${vendorAuth.token}` },
    });
    assert.ok(
      vendor1Orders.body.data.orders.some(
        (order) => order._id === vendor1Order._id
      )
    );

    const vendor2Orders = await apiFetch("/api/orders/vendor-orders", {
      headers: { Authorization: `Bearer ${vendor2Auth.token}` },
    });
    assert.ok(
      vendor2Orders.body.data.orders.some(
        (order) => order._id === vendor2Order._id
      )
    );

    const adminOrders = await apiFetch("/api/admin/orders?limit=100", {
      headers: { Authorization: `Bearer ${adminAuth.token}` },
    });
    assert.equal(adminOrders.status, 200);
    assert.ok(
      cartResponse.orderIds.every((orderId) =>
        adminOrders.body.data.orders.some((order) => order._id === orderId)
      )
    );

    // A tampered client price is ignored: only $11.25 is charged for one pizza.
    const tamperedOrder = await apiFetch("/api/orders", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${customerAuth.token}`,
      },
      body: JSON.stringify({
        items: [{ itemId: approvedItemId, quantity: 1, itemPrice: 0.01 }],
        deliveryDate: dateInUtcDays(22),
        deliveryAddress: "100 Server Price Road, Dhaka",
      }),
    });
    assert.equal(tamperedOrder.status, 201);
    assert.equal(tamperedOrder.body.data.order.itemPrice, 11.25);
    assert.equal(tamperedOrder.body.data.order.total, 11.25);

    // Admins can move any order through the delivery lifecycle, but vendors cannot.
    const tamperedOrderId = tamperedOrder.body.data.order._id;
    const adminUpdateOrder = await apiFetch(
      `/api/admin/orders/${tamperedOrderId}/status`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminAuth.token}`,
        },
        body: JSON.stringify({ status: "accepted" }),
      }
    );
    assert.equal(adminUpdateOrder.status, 200);
    assert.equal(adminUpdateOrder.body.data.order.status, "accepted");

    const adminInvalidStatus = await apiFetch(
      `/api/admin/orders/${tamperedOrderId}/status`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${adminAuth.token}`,
        },
        body: JSON.stringify({ status: "teleported" }),
      }
    );
    assert.equal(adminInvalidStatus.status, 422);

    const vendorAdminAttempt = await apiFetch(
      `/api/admin/orders/${tamperedOrderId}/status`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${vendorAuth.token}`,
        },
        body: JSON.stringify({ status: "rejected" }),
      }
    );
    assert.equal(vendorAdminAttempt.status, 403);

    const persistedAdminStatus = await db
      .collection("orders")
      .findOne({
        orderNumber: tamperedOrder.body.data.order.orderNumber,
      });
    assert.equal(persistedAdminStatus.status, "accepted");

    // Cancelling one grouped order cancels the whole checkout group.
    const cancelCartOrder = await apiFetch(
      `/api/orders/${vendor1Order._id}/cancel`,
      {
        method: "PATCH",
        headers: { Authorization: `Bearer ${customerAuth.token}` },
      }
    );
    assert.equal(cancelCartOrder.status, 200);

    const cancelledGroup = await db
      .collection("orders")
      .find({ orderGroupId: cartResponse.orderGroupId })
      .toArray();
    assert.ok(cancelledGroup.every((order) => order.status === "cancelled"));
  });

  it("retrieves and signs out an authenticated Better Auth session", async () => {
    const session = await apiFetch("/api/auth/get-session", {
      headers: { Cookie: customerAuth.cookie },
    });
    assert.equal(session.status, 200);
    assert.equal(session.body.user.id, customerAuth.user.id);

    const signedOut = await apiFetch("/api/auth/sign-out", {
      method: "POST",
      headers: { Cookie: customerAuth.cookie },
    });
    assert.equal(signedOut.status, 200);
    assert.ok(signedOut.headers.get("set-cookie"));
  });

  it("trusts only Vercel's single forwarded hop and rate-limits IPv4 and IPv6 clients", async () => {
    const localApp = express();
    configureProxyTrust(localApp, false);
    assert.equal(localApp.get("trust proxy"), false);

    const vercelApp = express();
    configureProxyTrust(vercelApp, true);
    assert.equal(vercelApp.get("trust proxy"), 1);
    vercelApp.use("/api/auth", authLimiter);
    vercelApp.post("/api/auth/sign-up/email", (req, res) => {
      res.json({ ip: req.ip, ips: req.ips });
    });

    const proxyServer = await new Promise((resolve) => {
      const listeningServer = vercelApp.listen(0, "127.0.0.1", () =>
        resolve(listeningServer)
      );
    });
    const address = proxyServer.address();
    const proxyUrl = `http://127.0.0.1:${address.port}/api/auth/sign-up/email`;
    const previousRateLimitTestSetting = process.env.ENABLE_RATE_LIMIT_IN_TEST;
    process.env.ENABLE_RATE_LIMIT_IN_TEST = "true";

    async function sendWithForwardedIp(ip) {
      return fetch(proxyUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Forwarded-For": `198.51.100.77, ${ip}`,
          Forwarded: "for=192.0.2.55",
        },
        body: "{}",
      });
    }

    try {
      const firstIpv4 = await sendWithForwardedIp("203.0.113.8");
      assert.equal(firstIpv4.status, 200);
      const clientAddresses = await firstIpv4.json();
      assert.equal(clientAddresses.ip, "203.0.113.8");
      assert.deepEqual(clientAddresses.ips, ["203.0.113.8"]);

      for (let request = 1; request < 40; request += 1) {
        const response = await sendWithForwardedIp("203.0.113.8");
        assert.equal(response.status, 200);
      }
      assert.equal((await sendWithForwardedIp("203.0.113.8")).status, 429);

      const otherIpv4 = await sendWithForwardedIp("203.0.113.9");
      assert.equal(otherIpv4.status, 200);

      const ipv6Addresses = [
        "2001:db8:abcd:1200::1",
        "2001:db8:abcd:12ff::1",
      ];
      const ipv6Keys = ipv6Addresses.map((ip) => ipKeyGenerator(ip));
      assert.equal(ipv6Keys[0], ipv6Keys[1]);
      assert.equal(ipKeyGenerator("192.0.2.1"), "192.0.2.1");

      for (let request = 0; request < 40; request += 1) {
        const address = ipv6Addresses[request % ipv6Addresses.length];
        const response = await sendWithForwardedIp(address);
        assert.equal(response.status, 200);
      }
      assert.equal(
        (await sendWithForwardedIp(ipv6Addresses[0])).status,
        429
      );
      assert.equal(
        (await sendWithForwardedIp("2001:db8:abcd:1300::1")).status,
        200
      );
    } finally {
      await new Promise((resolve, reject) => {
        proxyServer.close((error) => (error ? reject(error) : resolve()));
      });
      if (previousRateLimitTestSetting === undefined) {
        delete process.env.ENABLE_RATE_LIMIT_IN_TEST;
      } else {
        process.env.ENABLE_RATE_LIMIT_IN_TEST = previousRateLimitTestSetting;
      }
    }
  });
});
