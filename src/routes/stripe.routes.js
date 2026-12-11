import { Router } from "express";
import { ObjectId } from "mongodb";
import Stripe from "stripe";
import { getCollections } from "../config/db.js";
import { requireVendor, verifyToken } from "../middleware/auth.js";
import { sensitiveLimiter } from "../middleware/rateLimit.js";
import { AppError, asyncHandler, sendSuccess } from "../utils/errors.js";

const router = Router();

const SERVER_PREMIUM_PRICE_CENTS = 1999; // $19.99/month server-enforced
const SERVER_PREMIUM_CURRENCY = "usd";
const PREMIUM_DURATION_DAYS = 30;

let stripeInstance = null;

export function getStripeClient(app) {
  if (app?.locals?.stripeClient) {
    return app.locals.stripeClient;
  }
  const secretKey = process.env.STRIPE_SECRET_KEY;
  if (!secretKey) {
    throw new AppError(
      500,
      "Server configuration error: STRIPE_SECRET_KEY is not configured."
    );
  }
  if (!stripeInstance) {
    stripeInstance = new Stripe(secretKey);
  }
  return stripeInstance;
}

// Vendor: create Stripe Checkout Session for Vendor Premium subscription ONLY
router.post(
  "/create-checkout-session",
  verifyToken,
  requireVendor,
  sensitiveLimiter,
  asyncHandler(async (req, res) => {
    if (req.user.subscriptionPlan === "premium") {
      throw new AppError(409, "You already have an active Premium subscription.");
    }

    const clientOrigin = process.env.CLIENT_URL;
    if (!clientOrigin) {
      throw new AppError(
        500,
        "Server configuration error: CLIENT_URL is required."
      );
    }

    const stripe = getStripeClient(req.app);
    const lineItem = process.env.STRIPE_PREMIUM_PRICE_ID
      ? { price: process.env.STRIPE_PREMIUM_PRICE_ID, quantity: 1 }
      : {
          price_data: {
            currency: SERVER_PREMIUM_CURRENCY,
            unit_amount: SERVER_PREMIUM_PRICE_CENTS,
            recurring: { interval: "month" },
            product_data: {
              name: "PizzaHub Vendor Premium",
              description: "Unlimited active menu items on PizzaHub",
            },
          },
          quantity: 1,
        };

    const session = await stripe.checkout.sessions.create({
      mode: "subscription",
      customer_email: req.user.email,
      client_reference_id: req.user.id,
      metadata: {
        vendorId: req.user.id,
        plan: "premium",
      },
      line_items: [lineItem],
      success_url: `${clientOrigin}/subscription/success?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${clientOrigin}/subscription/cancel`,
    });

    return sendSuccess(
      res,
      { sessionId: session.id, url: session.url },
      "Checkout session created.",
      201
    );
  })
);

// Vendor: read own subscription status & transaction history
router.get(
  "/subscription-status",
  verifyToken,
  requireVendor,
  asyncHandler(async (req, res) => {
    const { transactions } = await getCollections();
    const history = await transactions
      .find({ vendorId: req.user.id })
      .sort({ createdAt: -1 })
      .limit(20)
      .toArray();

    return sendSuccess(
      res,
      {
        subscriptionPlan: req.user.subscriptionPlan,
        subscriptionExpiresAt: req.user.subscriptionExpiresAt,
        transactions: history,
      },
      "Subscription status fetched."
    );
  })
);

function buildUserFilter(vendorId) {
  return ObjectId.isValid(vendorId)
    ? { _id: new ObjectId(vendorId) }
    : { id: vendorId };
}

// Stripe's current API exposes the subscription under
// `invoice.parent.subscription_details.subscription`. Older payloads used the
// top-level `invoice.subscription` field, so support both shapes.
function getInvoiceSubscriptionId(invoice) {
  const parentSubscription =
    invoice?.parent?.subscription_details?.subscription;
  const id =
    parentSubscription && typeof parentSubscription === "object"
      ? parentSubscription.id
      : parentSubscription;
  return id || invoice?.subscription || null;
}

// Raw-body Stripe Webhook handler (mounted BEFORE express.json())
export async function handleStripeWebhook(req, res) {
  const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;
  if (!webhookSecret) {
    return res.status(500).json({
      success: false,
      message: "Server configuration error: STRIPE_WEBHOOK_SECRET is missing.",
    });
  }

  const sig = req.headers["stripe-signature"];
  if (!sig) {
    return res.status(400).json({
      success: false,
      message: "Missing stripe-signature header.",
    });
  }

  let event;
  try {
    const stripe = getStripeClient(req.app);
    event = stripe.webhooks.constructEvent(req.body, sig, webhookSecret);
  } catch (err) {
    console.warn("Stripe webhook signature verification failed.");
    return res.status(400).json({
      success: false,
      message: "Webhook signature verification failed.",
    });
  }

  try {
    const { users, transactions } = await getCollections();

    // Idempotency guard: prevent duplicate processing of the same Stripe event
    const existingEvent = await transactions.findOne({
      stripeEventId: event.id,
    });
    if (existingEvent) {
      return res.status(200).json({ received: true, duplicate: true });
    }

    if (event.type === "checkout.session.completed") {
      const session = event.data.object;
      const vendorId =
        session.metadata?.vendorId || session.client_reference_id;
      const isSubscriptionCheckout = session.mode === "subscription";
      const isPaidCheckout = ["paid", "no_payment_required"].includes(
        session.payment_status
      );

      if (vendorId && isSubscriptionCheckout && isPaidCheckout) {
        const expiresAt = new Date(
          Date.now() + PREMIUM_DURATION_DAYS * 24 * 60 * 60 * 1000
        );

        await users.updateOne(buildUserFilter(vendorId), {
          $set: {
            subscriptionPlan: "premium",
            subscriptionExpiresAt: expiresAt,
            stripeSubscriptionId: session.subscription || null,
            updatedAt: new Date(),
          },
        });

        await transactions.updateOne(
          { stripeSessionId: session.id },
          {
            $setOnInsert: {
              vendorId: String(vendorId),
              plan: "premium",
              amount:
                typeof session.amount_total === "number"
                  ? session.amount_total / 100
                  : SERVER_PREMIUM_PRICE_CENTS / 100,
              currency: session.currency || SERVER_PREMIUM_CURRENCY,
              stripeSessionId: session.id,
              stripeSubscriptionId: session.subscription || null,
              stripeEventId: event.id,
              status: "completed",
              createdAt: new Date(),
            },
          },
          { upsert: true }
        );
      }
    } else if (
      event.type === "customer.subscription.deleted" ||
      event.type === "invoice.payment_failed"
    ) {
      const obj = event.data.object;
      const subscriptionId =
        event.type === "invoice.payment_failed"
          ? getInvoiceSubscriptionId(obj)
          : obj.subscription || obj.id;
      if (subscriptionId) {
        const vendor = await users.findOne({
          stripeSubscriptionId: subscriptionId,
        });
        if (vendor) {
          await users.updateOne(
            { _id: vendor._id },
            {
              $set: {
                subscriptionPlan: "free",
                subscriptionExpiresAt: null,
                updatedAt: new Date(),
              },
            }
          );

          await transactions.insertOne({
            vendorId: String(vendor._id || vendor.id),
            plan: "free",
            amount: 0,
            currency: obj.currency || SERVER_PREMIUM_CURRENCY,
            stripeSessionId: `evt_${event.id}`,
            stripeSubscriptionId: subscriptionId,
            stripeEventId: event.id,
            status:
              event.type === "invoice.payment_failed" ? "failed" : "cancelled",
            createdAt: new Date(),
          });
        }
      }
    } else if (event.type === "invoice.payment_succeeded") {
      const invoice = event.data.object;
      const subscriptionId = getInvoiceSubscriptionId(invoice);
      if (subscriptionId) {
        const vendor = await users.findOne({
          stripeSubscriptionId: subscriptionId,
        });
        if (vendor) {
          const expiresAt = new Date(
            Date.now() + PREMIUM_DURATION_DAYS * 24 * 60 * 60 * 1000
          );
          await users.updateOne(
            { _id: vendor._id },
            {
              $set: {
                subscriptionPlan: "premium",
                subscriptionExpiresAt: expiresAt,
                updatedAt: new Date(),
              },
            }
          );

          await transactions.insertOne({
            vendorId: String(vendor._id || vendor.id),
            plan: "premium",
            amount:
              typeof invoice.amount_paid === "number"
                ? invoice.amount_paid / 100
                : SERVER_PREMIUM_PRICE_CENTS / 100,
            currency: invoice.currency || SERVER_PREMIUM_CURRENCY,
            stripeSessionId: `inv_${invoice.id || event.id}`,
            stripeSubscriptionId: subscriptionId,
            stripeEventId: event.id,
            status: "renewed",
            createdAt: new Date(),
          });
        }
      }
    }

    return res.status(200).json({ received: true });
  } catch (err) {
    console.error("Stripe webhook processing error:", err);
    return res.status(500).json({
      success: false,
      message: "Webhook processing failed.",
    });
  }
}

export default router;
