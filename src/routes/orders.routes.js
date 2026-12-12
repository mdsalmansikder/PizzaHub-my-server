import { randomBytes } from "node:crypto";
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

function roundMoney(value) {
  return Math.round((Number(value) + Number.EPSILON) * 100) / 100;
}

function createOrderNumber() {
  const time = Date.now().toString(36).toUpperCase();
  const random = randomBytes(3).toString("hex").toUpperCase();
  return `PH-${time}-${random}`;
}

// Customer: create an order from one item or a full multi-item cart.
// All prices are always recalculated from the current menu documents.
router.post(
  "/",
  verifyToken,
  requireCustomer,
  sensitiveLimiter,
  asyncHandler(async (req, res) => {
    const { items, deliveryDate, deliveryAddress, message } =
      validateOrderPayload(req.body);

    const { menuItems, orders, users } = await getCollections();

    const requestedIds = items.map((line) => line.itemId);
    const menuDocs = await menuItems
      .find({ _id: { $in: requestedIds } })
      .toArray();
    const menuMap = new Map(menuDocs.map((doc) => [String(doc._id), doc]));

    for (const line of items) {
      const item = menuMap.get(String(line.itemId));
      if (!item || item.status !== "approved" || item.isAvailable === false) {
        throw new AppError(
          404,
          "One or more menu items are no longer available. Refresh your cart and try again."
        );
      }
      if (String(item.vendorId) === req.user.id) {
        throw new AppError(403, "You cannot order your own menu item.");
      }
    }

    // Prevent duplicate active orders for the same item and delivery date.
    const dayStart = new Date(deliveryDate);
    dayStart.setUTCHours(0, 0, 0, 0);
    const dayEnd = new Date(deliveryDate);
    dayEnd.setUTCHours(23, 59, 59, 999);

    const existingActiveOrder = await orders.findOne({
      customerId: req.user.id,
      itemId: { $in: items.map((line) => String(line.itemId)) },
      deliveryDate: { $gte: dayStart, $lte: dayEnd },
      status: { $in: ["pending", "accepted"] },
    });

    if (existingActiveOrder) {
      throw new AppError(
        409,
        "You already have an active order for one of these menu items on the selected delivery date."
      );
    }

    // Resolve every vendor once, and block orders for blocked vendors.
    const vendorIds = [
      ...new Set(items.map((line) => String(menuMap.get(String(line.itemId)).vendorId))),
    ];
    const vendorObjectIds = vendorIds
      .filter((id) => ObjectId.isValid(id))
      .map((id) => new ObjectId(id));
    const vendorDocs = await users
      .find({
        $or: [
          ...(vendorObjectIds.length ? [{ _id: { $in: vendorObjectIds } }] : []),
          { id: { $in: vendorIds } },
        ],
      })
      .toArray();
    const vendorMap = new Map();
    for (const vendorDoc of vendorDocs) {
      if (vendorDoc._id) vendorMap.set(String(vendorDoc._id), vendorDoc);
      if (vendorDoc.id) vendorMap.set(String(vendorDoc.id), vendorDoc);
    }

    for (const vendorId of vendorIds) {
      const vendorDoc = vendorMap.get(vendorId);
      if (!vendorDoc || vendorDoc.isBlocked) {
        throw new AppError(404, "This vendor is not currently accepting orders.");
      }
    }

    // Recalculate every line price from the database, never from the client.
    const groupedLines = new Map();
    const orderCountIncrements = new Map();

    for (const line of items) {
      const item = menuMap.get(String(line.itemId));
      const vendorId = String(item.vendorId);
      const discountPercent = Number(item.discountPercent) || 0;
      const unitPrice = roundMoney(
        discountPercent > 0
          ? item.price * (1 - discountPercent / 100)
          : item.price
      );
      const lineTotal = roundMoney(unitPrice * line.quantity);

      if (!groupedLines.has(vendorId)) groupedLines.set(vendorId, []);
      groupedLines.get(vendorId).push({
        itemId: String(item._id),
        itemName: item.itemName,
        itemImage: item.images?.[0] || null,
        itemPrice: unitPrice,
        originalPrice: item.price,
        discountPercent,
        quantity: line.quantity,
        lineTotal,
      });

      orderCountIncrements.set(
        String(item._id),
        (orderCountIncrements.get(String(item._id)) || 0) + line.quantity
      );
    }

    const orderGroupId = new ObjectId().toString();
    const now = new Date();
    const orderDocuments = [];

    for (const [vendorId, lines] of groupedLines.entries()) {
      const vendorDoc = vendorMap.get(vendorId);
      const subtotal = roundMoney(
        lines.reduce((sum, line) => sum + line.lineTotal, 0)
      );
      const firstLine = lines[0];
      const quantity = lines.reduce((sum, line) => sum + line.quantity, 0);

      orderDocuments.push({
        orderNumber: createOrderNumber(),
        orderGroupId,
        // Legacy top-level fields keep existing dashboards and reports working.
        itemId: firstLine.itemId,
        itemName: firstLine.itemName,
        itemPrice: firstLine.itemPrice,
        originalPrice: firstLine.originalPrice,
        discountPercent: firstLine.discountPercent,
        itemImage: firstLine.itemImage,
        items: lines,
        itemCount: lines.length,
        quantity,
        subtotal,
        total: subtotal,
        currency: "USD",
        vendorId,
        vendorName:
          vendorDoc?.businessName ||
          vendorDoc?.name ||
          `Vendor #${vendorId.slice(-5)}`,
        customerId: req.user.id,
        customerName: req.user.name || req.user.email,
        deliveryDate,
        deliveryAddress,
        message,
        status: "pending",
        createdAt: now,
        updatedAt: now,
      });
    }

    let createdOrders;
    try {
      const insertResult = await orders.insertMany(orderDocuments);
      const insertedIds = Object.entries(insertResult.insertedIds)
        .sort(([a], [b]) => Number(a) - Number(b))
        .map(([, id]) => id);
      createdOrders = orderDocuments.map((doc, index) => ({
        _id: insertedIds[index],
        ...doc,
      }));
    } catch (error) {
      // Never leave a partially written checkout behind.
      await orders.deleteMany({ orderGroupId });
      throw error;
    }

    await Promise.all(
      [...orderCountIncrements.entries()].map(([itemId, quantity]) =>
        menuItems.updateOne(
          { _id: new ObjectId(itemId) },
          { $inc: { orderCount: quantity } }
        )
      )
    );

    return sendSuccess(
      res,
      {
        order: createdOrders[0],
        orders: createdOrders,
        orderIds: createdOrders.map((order) => String(order._id)),
        orderGroupId,
        total: roundMoney(
          createdOrders.reduce((sum, order) => sum + order.total, 0)
        ),
      },
      createdOrders.length > 1
        ? "Orders placed successfully."
        : "Order placed successfully.",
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

    // A cart checkout may produce one order document per vendor. Cancelling any
    // of them cancels the whole checkout group while every order is pending.
    const cancelFilter = existing.orderGroupId
      ? { orderGroupId: existing.orderGroupId, customerId: req.user.id, status: "pending" }
      : { _id: orderId, customerId: req.user.id, status: "pending" };

    const updated = await orders.findOneAndUpdate(
      cancelFilter,
      { $set: { status: "cancelled", updatedAt: new Date() } },
      { returnDocument: "after" }
    );

    if (!updated) {
      throw new AppError(
        409,
        `Cannot cancel order with status '${existing.status}'. Only pending orders can be cancelled.`
      );
    }

    if (existing.orderGroupId) {
      await orders.updateMany(
        {
          orderGroupId: existing.orderGroupId,
          customerId: req.user.id,
          status: "pending",
        },
        { $set: { status: "cancelled", updatedAt: new Date() } }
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
