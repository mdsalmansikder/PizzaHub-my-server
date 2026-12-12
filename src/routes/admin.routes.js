import { Router } from "express";
import { ObjectId } from "mongodb";
import { getCollections } from "../config/db.js";
import { requireAdmin, sanitizeUser, verifyToken } from "../middleware/auth.js";
import { AppError, asyncHandler, sendSuccess } from "../utils/errors.js";
import {
  escapeRegex,
  ORDER_STATUSES,
  toObjectId,
} from "../utils/validators.js";

const router = Router();

router.use(verifyToken, requireAdmin);

// List/search/filter users
router.get(
  "/users",
  asyncHandler(async (req, res) => {
    const { search = "", role = "", page = "1", limit = "20" } = req.query;
    const pageNum = Math.max(1, Number.parseInt(String(page), 10) || 1);
    const limitNum = Math.min(
      100,
      Math.max(1, Number.parseInt(String(limit), 10) || 20)
    );
    const skip = (pageNum - 1) * limitNum;

    const filter = {};
    if (typeof search === "string" && search.trim()) {
      const pattern = new RegExp(escapeRegex(search.trim()), "i");
      filter.$or = [{ name: pattern }, { email: pattern }];
    }
    if (
      typeof role === "string" &&
      ["vendor", "customer", "admin"].includes(role.trim())
    ) {
      filter.role = role.trim();
    }

    const { users } = await getCollections();
    const [docs, total] = await Promise.all([
      users
        .find(filter)
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(limitNum)
        .toArray(),
      users.countDocuments(filter),
    ]);

    return sendSuccess(
      res,
      {
        users: docs.map(sanitizeUser),
        pagination: {
          total,
          page: pageNum,
          limit: limitNum,
          totalPages: Math.ceil(total / limitNum),
        },
      },
      "Users fetched."
    );
  })
);

// View user details
router.get(
  "/users/:id",
  asyncHandler(async (req, res) => {
    const { users } = await getCollections();
    const id = req.params.id;
    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { id };
    const userDoc = await users.findOne(filter);

    if (!userDoc) {
      throw new AppError(404, "User not found.");
    }

    return sendSuccess(res, { user: sanitizeUser(userDoc) }, "User fetched.");
  })
);

// Block / unblock user
router.patch(
  "/users/:id/block",
  asyncHandler(async (req, res) => {
    const { isBlocked } = req.body || {};
    if (typeof isBlocked !== "boolean") {
      throw new AppError(422, "isBlocked must be a boolean.");
    }

    const id = req.params.id;
    if (id === req.user.id) {
      throw new AppError(400, "Admin cannot block or unblock themselves.");
    }

    const { users } = await getCollections();
    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { id };
    const updated = await users.findOneAndUpdate(
      filter,
      { $set: { isBlocked, updatedAt: new Date() } },
      { returnDocument: "after" }
    );

    if (!updated) {
      throw new AppError(404, "User not found.");
    }

    return sendSuccess(
      res,
      { user: sanitizeUser(updated) },
      `User ${isBlocked ? "blocked" : "unblocked"} successfully.`
    );
  })
);

// Approve or reject a customer's vendor application
router.patch(
  "/users/:id/vendor-application",
  asyncHandler(async (req, res) => {
    const { status } = req.body || {};
    if (!["approved", "rejected"].includes(status)) {
      throw new AppError(422, "status must be 'approved' or 'rejected'.");
    }

    const { users } = await getCollections();
    const id = req.params.id;
    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { id };
    const existing = await users.findOne(filter);

    if (!existing) {
      throw new AppError(404, "User not found.");
    }

    if (existing.role === "admin") {
      throw new AppError(
        403,
        "Admin accounts cannot be converted through the vendor application flow."
      );
    }

    if (existing.vendorApplicationStatus !== "pending") {
      throw new AppError(
        409,
        "This user has no pending vendor application to review."
      );
    }

    const updateFields = {
      vendorApplicationStatus: status,
      updatedAt: new Date(),
    };

    if (status === "approved") {
      updateFields.role = "vendor";
      updateFields.subscriptionPlan = existing.subscriptionPlan || "free";
      if (existing.vendorApplication?.businessName) {
        updateFields.businessName = existing.vendorApplication.businessName;
      }
      if (existing.vendorApplication?.location) {
        updateFields.location = existing.vendorApplication.location;
      }
      if (existing.vendorApplication?.bio) {
        updateFields.bio = existing.vendorApplication.bio;
      }
    }

    const updated = await users.findOneAndUpdate(
      { ...filter, vendorApplicationStatus: "pending" },
      { $set: updateFields },
      { returnDocument: "after" }
    );

    if (!updated) {
      throw new AppError(
        409,
        "This vendor application was already reviewed. Refresh and try again."
      );
    }

    return sendSuccess(
      res,
      { user: sanitizeUser(updated) },
      `Vendor application ${status}.`
    );
  })
);

// List all menu items (for approval/management)
router.get(
  "/menu-items",
  asyncHandler(async (req, res) => {
    const { status = "", search = "", page = "1", limit = "20" } = req.query;
    const pageNum = Math.max(1, Number.parseInt(String(page), 10) || 1);
    const limitNum = Math.min(
      100,
      Math.max(1, Number.parseInt(String(limit), 10) || 20)
    );
    const skip = (pageNum - 1) * limitNum;

    const filter = {};
    if (
      typeof status === "string" &&
      ["pending", "approved", "rejected", "inactive"].includes(status.trim())
    ) {
      filter.status = status.trim();
    }
    if (typeof search === "string" && search.trim()) {
      const pattern = new RegExp(escapeRegex(search.trim()), "i");
      filter.$or = [{ itemName: pattern }, { description: pattern }];
    }

    const { menuItems } = await getCollections();
    const [items, total] = await Promise.all([
      menuItems
        .find(filter)
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(limitNum)
        .toArray(),
      menuItems.countDocuments(filter),
    ]);

    return sendSuccess(
      res,
      {
        items,
        pagination: {
          total,
          page: pageNum,
          limit: limitNum,
          totalPages: Math.ceil(total / limitNum),
        },
      },
      "Admin menu items fetched."
    );
  })
);

// Approve, reject, or deactivate a menu item
router.patch(
  "/menu-items/:id/status",
  asyncHandler(async (req, res) => {
    const itemId = toObjectId(req.params.id, "menu item ID");
    const { status } = req.body || {};

    if (!["approved", "rejected", "inactive"].includes(status)) {
      throw new AppError(
        422,
        "status must be 'approved', 'rejected', or 'inactive'."
      );
    }

    const { menuItems } = await getCollections();
    const updated = await menuItems.findOneAndUpdate(
      { _id: itemId },
      {
        $set: {
          status,
          reviewedBy: req.user.id,
          reviewedAt: new Date(),
          updatedAt: new Date(),
        },
      },
      { returnDocument: "after" }
    );

    if (!updated) {
      throw new AppError(404, "Menu item not found.");
    }

    return sendSuccess(res, { item: updated }, `Menu item ${status}.`);
  })
);

// View platform orders
router.get(
  "/orders",
  asyncHandler(async (req, res) => {
    const { status = "", page = "1", limit = "20" } = req.query;
    const pageNum = Math.max(1, Number.parseInt(String(page), 10) || 1);
    const limitNum = Math.min(
      100,
      Math.max(1, Number.parseInt(String(limit), 10) || 20)
    );
    const skip = (pageNum - 1) * limitNum;

    const filter = {};
    if (
      typeof status === "string" &&
      ORDER_STATUSES.includes(status.trim())
    ) {
      filter.status = status.trim();
    }

    const { orders } = await getCollections();
    const [list, total] = await Promise.all([
      orders
        .find(filter)
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(limitNum)
        .toArray(),
      orders.countDocuments(filter),
    ]);

    return sendSuccess(
      res,
      {
        orders: list,
        pagination: {
          total,
          page: pageNum,
          limit: limitNum,
          totalPages: Math.ceil(total / limitNum),
        },
      },
      "Platform orders fetched."
    );
  })
);

// Admin: update the status of any platform order
router.patch(
  "/orders/:id/status",
  asyncHandler(async (req, res) => {
    const orderId = toObjectId(req.params.id, "order ID");
    const { status } = req.body || {};

    if (typeof status !== "string" || !ORDER_STATUSES.includes(status)) {
      throw new AppError(
        422,
        `status must be one of: ${ORDER_STATUSES.join(", ")}.`
      );
    }

    const { orders } = await getCollections();
    const updated = await orders.findOneAndUpdate(
      { _id: orderId },
      { $set: { status, updatedAt: new Date() } },
      { returnDocument: "after" }
    );

    if (!updated) {
      throw new AppError(404, "Order not found.");
    }

    return sendSuccess(res, { order: updated }, `Order ${status}.`);
  })
);

// View platform transactions
router.get(
  "/transactions",
  asyncHandler(async (req, res) => {
    const { page = "1", limit = "20" } = req.query;
    const pageNum = Math.max(1, Number.parseInt(String(page), 10) || 1);
    const limitNum = Math.min(
      100,
      Math.max(1, Number.parseInt(String(limit), 10) || 20)
    );
    const skip = (pageNum - 1) * limitNum;

    const { transactions } = await getCollections();
    const [list, total] = await Promise.all([
      transactions
        .find({})
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(limitNum)
        .toArray(),
      transactions.countDocuments({}),
    ]);

    return sendSuccess(
      res,
      {
        transactions: list,
        pagination: {
          total,
          page: pageNum,
          limit: limitNum,
          totalPages: Math.ceil(total / limitNum),
        },
      },
      "Platform transactions fetched."
    );
  })
);

export default router;
