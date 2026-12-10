import "dotenv/config";
import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import Stripe from "stripe";

// Isolate test database BEFORE importing app/db
process.env.NODE_ENV = "test";
process.env.DB_NAME = "a09assairmentdata_test";
process.env.CLIENT_URL = "http://localhost:3000";
process.env.BETTER_AUTH_SECRET =
  process.env.BETTER_AUTH_SECRET || "test-only-better-auth-secret-32-chars-min";
process.env.STRIPE_WEBHOOK_SECRET = "whsec_test_secret_1234567890";

const { default: app } = await import("../index.js");
const { closeMongoDB, connectToMongoDB, getDb } = await import("../src/config/db.js");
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
    assert.equal(health.body.data.database, "a09assairmentdata_test");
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
      email: "customer1@pizzahub.test",
      password: "Password1",
      role: "customer",
    });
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

  it("rejects missing or invalid JWT tokens with 401", async () => {
    const noToken = await apiFetch("/api/users/me");
    assert.equal(noToken.status, 401);

    const badToken = await apiFetch("/api/users/me", {
      headers: { Authorization: "Bearer invalid.jwt.token" },
    });
    assert.equal(badToken.status, 401);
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
        deliveryDate: "2026-12-20",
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
        deliveryDate: "2026-12-20",
        deliveryAddress: "123 Pizza St, Dhaka",
      }),
    });
    assert.equal(pendingOrder.status, 404);

    // Customer places valid order 1 and cancels it
    const order1 = await apiFetch("/api/orders", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${customerAuth.token}`,
      },
      body: JSON.stringify({
        itemId: approvedItemId,
        deliveryDate: "2026-12-20",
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
        deliveryDate: "2026-12-21",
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
});
