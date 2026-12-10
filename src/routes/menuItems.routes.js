import { Router } from "express";
import { getCollections } from "../config/db.js";
import { requireVendor, verifyToken } from "../middleware/auth.js";
import { sensitiveLimiter } from "../middleware/rateLimit.js";
import { AppError, asyncHandler, sendSuccess } from "../utils/errors.js";
import {
  escapeRegex,
  toObjectId,
  validateMenuItemPayload,
} from "../utils/validators.js";

const router = Router();
const FREE_PLAN_MAX_ACTIVE_ITEMS = 3;

// Public browse, search, filter, sort, pagination (approved/active only)
router.get(
  "/",
  asyncHandler(async (req, res) => {
    const {
      search = "",
      category = "",
      location = "",
      sort = "newest",
      page = "1",
      limit = "12",
    } = req.query;

    const pageNum = Math.max(1, Number.parseInt(String(page), 10) || 1);
    const limitNum = Math.min(
      50,
      Math.max(1, Number.parseInt(String(limit), 10) || 12)
    );
    const skip = (pageNum - 1) * limitNum;

    const filter = { status: "approved" };

    if (typeof search === "string" && search.trim()) {
      const safePattern = new RegExp(escapeRegex(search.trim()), "i");
      filter.$or = [{ itemName: safePattern }, { description: safePattern }];
    }

    if (typeof category === "string" && category.trim()) {
      filter.category = new RegExp(`^${escapeRegex(category.trim())}$`, "i");
    }

    if (typeof location === "string" && location.trim()) {
      filter.location = new RegExp(escapeRegex(location.trim()), "i");
    }

    let sortStage = { createdAt: -1 };
    if (sort === "price_asc") sortStage = { price: 1, createdAt: -1 };
    else if (sort === "price_desc") sortStage = { price: -1, createdAt: -1 };

    const { menuItems } = await getCollections();

    const [items, total] = await Promise.all([
      menuItems
        .find(filter)
        .sort(sortStage)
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
      "Menu items fetched."
    );
  })
);

// Vendor: read own menu items
router.get(
  "/vendor/my-items",
  verifyToken,
  requireVendor,
  asyncHandler(async (req, res) => {
    const { menuItems } = await getCollections();
    const filter = { vendorId: req.user.id };

    if (
      typeof req.query.status === "string" &&
      ["pending", "approved", "rejected", "inactive"].includes(req.query.status)
    ) {
      filter.status = req.query.status;
    }

    const items = await menuItems
      .find(filter)
      .sort({ createdAt: -1 })
      .toArray();

    return sendSuccess(res, { items }, "Vendor menu items fetched.");
  })
);

// Public: read a specific approved menu item
router.get(
  "/:id",
  asyncHandler(async (req, res) => {
    const itemId = toObjectId(req.params.id, "menu item ID");
    const { menuItems } = await getCollections();
    const item = await menuItems.findOne({ _id: itemId });

    if (!item || item.status !== "approved") {
      throw new AppError(404, "Menu item not found.");
    }

    return sendSuccess(res, { item }, "Menu item fetched.");
  })
);

// Vendor: create menu item (Free plan max 3 active/pending items)
router.post(
  "/",
  verifyToken,
  requireVendor,
  sensitiveLimiter,
  asyncHandler(async (req, res) => {
    const data = validateMenuItemPayload(req.body, { partial: false });
    const { menuItems } = await getCollections();

    const isPremium = req.user.subscriptionPlan === "premium";
    const activeCountFilter = {
      vendorId: req.user.id,
      status: { $in: ["pending", "approved"] },
    };

    if (!isPremium) {
      const currentCount = await menuItems.countDocuments(activeCountFilter);
      if (currentCount >= FREE_PLAN_MAX_ACTIVE_ITEMS) {
        throw new AppError(
          403,
          `Free plan allows a maximum of ${FREE_PLAN_MAX_ACTIVE_ITEMS} active/pending menu items. Upgrade to Premium for unlimited items.`
        );
      }
    }

    const newItem = {
      vendorId: req.user.id,
      ...data,
      status: "pending",
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const result = await menuItems.insertOne(newItem);

    // Concurrent-request guard for Free plan limit
    if (!isPremium) {
      const postInsertCount = await menuItems.countDocuments(activeCountFilter);
      if (postInsertCount > FREE_PLAN_MAX_ACTIVE_ITEMS) {
        await menuItems.deleteOne({ _id: result.insertedId });
        throw new AppError(
          403,
          `Free plan allows a maximum of ${FREE_PLAN_MAX_ACTIVE_ITEMS} active/pending menu items. Upgrade to Premium for unlimited items.`
        );
      }
    }

    return sendSuccess(
      res,
      { item: { _id: result.insertedId, ...newItem } },
      "Menu item created and pending admin approval.",
      201
    );
  })
);

// Vendor: update own menu item
router.patch(
  "/:id",
  verifyToken,
  requireVendor,
  asyncHandler(async (req, res) => {
    const itemId = toObjectId(req.params.id, "menu item ID");
    const { menuItems } = await getCollections();

    const existing = await menuItems.findOne({ _id: itemId });
    if (!existing) {
      throw new AppError(404, "Menu item not found.");
    }
    if (String(existing.vendorId) !== req.user.id) {
      throw new AppError(403, "Forbidden! You can only modify your own menu items.");
    }

    if ("status" in (req.body || {}) && req.body.status !== "inactive") {
      throw new AppError(
        403,
        "Vendors cannot approve or set arbitrary status on menu items."
      );
    }

    const bodyForValidation = { ...req.body };
    delete bodyForValidation.status;

    const updates =
      Object.keys(bodyForValidation).length > 0
        ? validateMenuItemPayload(bodyForValidation, { partial: true })
        : {};

    if (req.body?.status === "inactive") {
      updates.status = "inactive";
    }

    if (Object.keys(updates).length === 0) {
      throw new AppError(400, "No valid fields provided to update.");
    }

    updates.updatedAt = new Date();

    const updated = await menuItems.findOneAndUpdate(
      { _id: itemId, vendorId: req.user.id },
      { $set: updates },
      { returnDocument: "after" }
    );

    return sendSuccess(res, { item: updated }, "Menu item updated.");
  })
);

// Vendor: delete own menu item
router.delete(
  "/:id",
  verifyToken,
  requireVendor,
  asyncHandler(async (req, res) => {
    const itemId = toObjectId(req.params.id, "menu item ID");
    const { menuItems } = await getCollections();

    const existing = await menuItems.findOne({ _id: itemId });
    if (!existing) {
      throw new AppError(404, "Menu item not found.");
    }
    if (String(existing.vendorId) !== req.user.id) {
      throw new AppError(403, "Forbidden! You can only delete your own menu items.");
    }

    await menuItems.deleteOne({ _id: itemId, vendorId: req.user.id });

    return sendSuccess(res, null, "Menu item deleted successfully.");
  })
);

export default router;
