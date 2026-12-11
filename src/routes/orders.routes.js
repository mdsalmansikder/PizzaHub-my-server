import { Router } from "express";
import { ObjectId } from "mongodb";
import { getCollections } from "../config/db.js";
import {
  requireCustomer,
  requireVendor,
  verifyToken,
} from "../middleware/auth.js";
import { sensitiveLimiter } from "../middleware/rateLimit.js";
import { AppError, asyncHandler, sendSuccess } from "../utils/errors.js";
import {
  ORDER_STATUSES,
  toObjectId,
  validateOrderPayload,
} from "../utils/validators.js";

const router = Router();

const ALLOWED_VENDOR_TRANSITIONS = {
  pending: ["accepted", "rejected"],
  accepted: ["preparing", "rejected"],
  preparing: ["out_for_delivery", "delivered"],
  out_for_delivery: ["delivered"],
};

// Customer: create an order (no Stripe involved)
router.post(
  "/",
  verifyToken,
  requireCustomer,
  sensitiveLimiter,
  asyncHandler(async (req, res) => {
    const { itemId, deliveryDate, deliveryAddress, message } =
      validateOrderPayload(req.body);

    const { menuItems, orders, users } = await getCollections();
    const item = await menuItems.findOne({ _id: itemId });

    if (!item || item.status !== "approved" || item.isAvailable === false) {
      throw new AppError(
        404,
        "Menu item not found or is not currently available."
      );
    }

    if (String(item.vendorId) === req.user.id) {
      throw new AppError(403, "You cannot order your own menu item.");
    }

    // Prevent duplicate active orders for the same item and delivery date
    const dayStart = new Date(deliveryDate);
    dayStart.setUTCHours(0, 0, 0, 0);
    const dayEnd = new Date(deliveryDate);
    dayEnd.setUTCHours(23, 59, 59, 999);

    const existingActiveOrder = await orders.findOne({
      customerId: req.user.id,
      itemId: String(item._id),
      deliveryDate: { $gte: dayStart, $lte: dayEnd },
      status: { $in: ["pending", "accepted"] },
    });

    if (existingActiveOrder) {
      throw new AppError(
        409,
        "You already have an active order for this menu item on the selected delivery date."
      );
    }

    const vendorQuery = ObjectId.isValid(item.vendorId)
      ? { $or: [{ _id: new ObjectId(item.vendorId) }, { id: item.vendorId }] }
      : { id: item.vendorId };
    const vendorDoc = await users.findOne(vendorQuery);

    if (!vendorDoc || vendorDoc.isBlocked) {
      throw new AppError(404, "This vendor is not currently accepting orders.");
    }

    const discountPercent = Number(item.discountPercent) || 0;
    const finalPrice =
      discountPercent > 0
        ? Math.round(item.price * (1 - discountPercent / 100) * 100) / 100
        : item.price;

    const newOrder = {
      itemId: String(item._id),
      itemName: item.itemName,
      itemPrice: finalPrice,
      originalPrice: item.price,
      discountPercent,
      itemImage: item.images?.[0] || null,
      vendorId: String(item.vendorId),
      vendorName:
        vendorDoc?.businessName || vendorDoc?.name || `Vendor #${String(item.vendorId).slice(-5)}`,
      customerId: req.user.id,
      customerName: req.user.name || req.user.email,
      deliveryDate,
      deliveryAddress,
      message,
      status: "pending",
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const result = await orders.insertOne(newOrder);
    await menuItems.updateOne({ _id: itemId }, { $inc: { orderCount: 1 } });

    return sendSuccess(
      res,
      { order: { _id: result.insertedId, ...newOrder } },
      "Order placed successfully.",
      201
    );
  })
);

// Customer: read own orders
router.get(
  "/my-orders",
  verifyToken,
  requireCustomer,
  asyncHandler(async (req, res) => {
    const { orders } = await getCollections();
    const list = await orders
      .find({ customerId: req.user.id })
      .sort({ createdAt: -1 })
      .toArray();

    return sendSuccess(res, { orders: list }, "Customer orders fetched.");
  })
);

// Vendor: read orders belonging to this vendor
router.get(
  "/vendor-orders",
  verifyToken,
  requireVendor,
  asyncHandler(async (req, res) => {
    const { orders } = await getCollections();
    const filter = { vendorId: req.user.id };

    if (
      typeof req.query.status === "string" &&
      ORDER_STATUSES.includes(req.query.status)
    ) {
      filter.status = req.query.status;
    }

    const list = await orders
      .find(filter)
      .sort({ createdAt: -1 })
      .toArray();

    return sendSuccess(res, { orders: list }, "Vendor orders fetched.");
  })
);

// Read specific order (owning customer, owning vendor, or admin)
router.get(
  "/:id",
  verifyToken,
  asyncHandler(async (req, res) => {
    const orderId = toObjectId(req.params.id, "order ID");
    const { orders } = await getCollections();
    const order = await orders.findOne({ _id: orderId });

    if (!order) {
      throw new AppError(404, "Order not found.");
    }

    const isOwnerCustomer = String(order.customerId) === req.user.id;
    const isOwnerVendor = String(order.vendorId) === req.user.id;
    const isAdmin = req.user.role === "admin";

    if (!isOwnerCustomer && !isOwnerVendor && !isAdmin) {
      throw new AppError(403, "Forbidden! You do not have access to this order.");
    }

    return sendSuccess(res, { order }, "Order fetched.");
  })
);

// Customer: cancel own pending order
router.patch(
  "/:id/cancel",
  verifyToken,
  requireCustomer,
  asyncHandler(async (req, res) => {
    const orderId = toObjectId(req.params.id, "order ID");
    const { orders } = await getCollections();

    const existing = await orders.findOne({ _id: orderId });
    if (!existing) {
      throw new AppError(404, "Order not found.");
    }
    if (String(existing.customerId) !== req.user.id) {
      throw new AppError(403, "Forbidden! You can only cancel your own orders.");
    }

    const updated = await orders.findOneAndUpdate(
      { _id: orderId, customerId: req.user.id, status: "pending" },
      { $set: { status: "cancelled", updatedAt: new Date() } },
      { returnDocument: "after" }
    );

    if (!updated) {
      throw new AppError(
        409,
        `Cannot cancel order with status '${existing.status}'. Only pending orders can be cancelled.`
      );
    }

    return sendSuccess(res, { order: updated }, "Order cancelled.");
  })
);

// Vendor: accept, reject, prepare, or update order delivery status
router.patch(
  "/:id/status",
  verifyToken,
  requireVendor,
  asyncHandler(async (req, res) => {
    const orderId = toObjectId(req.params.id, "order ID");
    const nextStatus = req.body?.status;

    const validVendorTargetStatuses = [
      "accepted",
      "rejected",
      "preparing",
      "out_for_delivery",
      "delivered",
    ];
    if (!validVendorTargetStatuses.includes(nextStatus)) {
      throw new AppError(
        422,
        `status must be one of: ${validVendorTargetStatuses.join(", ")}.`
      );
    }

    const { orders } = await getCollections();
    const existing = await orders.findOne({ _id: orderId });
    if (!existing) {
      throw new AppError(404, "Order not found.");
    }
    if (String(existing.vendorId) !== req.user.id) {
      throw new AppError(
        403,
        "Forbidden! You can only update orders for your own menu items."
      );
    }

    const allowedNext = ALLOWED_VENDOR_TRANSITIONS[existing.status] || [];
    if (!allowedNext.includes(nextStatus)) {
      throw new AppError(
        409,
        `Cannot transition order from '${existing.status}' to '${nextStatus}'.`
      );
    }

    const updated = await orders.findOneAndUpdate(
      { _id: orderId, vendorId: req.user.id, status: existing.status },
      { $set: { status: nextStatus, updatedAt: new Date() } },
      { returnDocument: "after" }
    );

    if (!updated) {
      throw new AppError(
        409,
        `Cannot transition order from '${existing.status}' to '${nextStatus}'.`
      );
    }

    return sendSuccess(res, { order: updated }, `Order ${nextStatus}.`);
  })
);

export default router;
