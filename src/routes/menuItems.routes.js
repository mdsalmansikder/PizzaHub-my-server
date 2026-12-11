import { Router } from "express";
import { ObjectId } from "mongodb";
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

async function getBlockedVendorIds(users) {
  const blockedVendors = await users
    .find({ isBlocked: true })
    .project({ _id: 1, id: 1 })
    .toArray();

  const ids = [];
  for (const vendor of blockedVendors) {
    if (vendor._id) ids.push(String(vendor._id));
    if (vendor.id) ids.push(String(vendor.id));
  }
  return ids;
}

async function isVendorBlocked(users, vendorId) {
  if (!vendorId) return false;
  const query = ObjectId.isValid(vendorId)
    ? { $or: [{ _id: new ObjectId(vendorId) }, { id: String(vendorId) }] }
    : { id: String(vendorId) };
  const vendor = await users.findOne({ ...query, isBlocked: true });
  return Boolean(vendor);
}

async function enrichItemsWithVendorInfo(items, users) {
  if (!items.length) return items;
  const vendorIds = [...new Set(items.map((i) => String(i.vendorId)).filter(Boolean))];
  const objectIds = vendorIds.filter((id) => ObjectId.isValid(id)).map((id) => new ObjectId(id));

  const vendorDocs = await users
    .find({
      $or: [
        ...(objectIds.length ? [{ _id: { $in: objectIds } }] : []),
        { id: { $in: vendorIds } },
      ],
    })
    .toArray();

  const vendorMap = new Map();
  for (const v of vendorDocs) {
    const info = {
      vendorName: v.businessName || v.name || "Independent Kitchen",
      vendorPlan: v.subscriptionPlan || "free",
    };
    if (v._id) vendorMap.set(String(v._id), info);
    if (v.id) vendorMap.set(String(v.id), info);
  }

  return items.map((item) => {
    const info = vendorMap.get(String(item.vendorId));
    return {
      ...item,
      isAvailable: item.isAvailable !== false,
      discountPercent: Number(item.discountPercent) || 0,
      isFeatured: Boolean(item.isFeatured),
      vendorName: info?.vendorName || `Vendor #${String(item.vendorId).slice(-5)}`,
      vendorPlan: info?.vendorPlan || "free",
    };
  });
}

// Public browse, search, filter, sort, pagination (approved & available only)
router.get(
  "/",
  asyncHandler(async (req, res) => {
    const {
      search = "",
      category = "",
      location = "",
      vendorId = "",
      featured = "",
      discounted = "",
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

    const filter = {
      status: "approved",
      isAvailable: { $ne: false },
    };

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

    if (typeof vendorId === "string" && vendorId.trim()) {
      filter.vendorId = vendorId.trim();
    }

    if (featured === "true") {
      filter.isFeatured = true;
    }

    if (discounted === "true") {
      filter.discountPercent = { $gt: 0 };
    }

    let sortStage = { createdAt: -1 };
    if (sort === "price_asc") sortStage = { price: 1, createdAt: -1 };
    else if (sort === "price_desc") sortStage = { price: -1, createdAt: -1 };
    else if (sort === "popular") sortStage = { orderCount: -1, isFeatured: -1, createdAt: -1 };

    const { menuItems, users } = await getCollections();

    const blockedVendorIds = await getBlockedVendorIds(users);
    if (blockedVendorIds.length) {
      filter.vendorId = {
        ...(typeof filter.vendorId === "string"
          ? { $eq: filter.vendorId }
          : {}),
        $nin: blockedVendorIds,
      };
    }

    const [rawItems, total] = await Promise.all([
      menuItems
        .find(filter)
        .sort(sortStage)
        .skip(skip)
        .limit(limitNum)
        .toArray(),
      menuItems.countDocuments(filter),
    ]);

    const items = await enrichItemsWithVendorInfo(rawItems, users);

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

// Public: read a specific approved & available menu item
router.get(
  "/:id",
  asyncHandler(async (req, res) => {
    const itemId = toObjectId(req.params.id, "menu item ID");
    const { menuItems, users } = await getCollections();
    const item = await menuItems.findOne({ _id: itemId });

    if (!item || item.status !== "approved" || item.isAvailable === false) {
      throw new AppError(404, "Menu item not found.");
    }

    if (await isVendorBlocked(users, item.vendorId)) {
      throw new AppError(404, "Menu item not found.");
    }

    const [enriched] = await enrichItemsWithVendorInfo([item], users);
    return sendSuccess(res, { item: enriched }, "Menu item fetched.");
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
      isAvailable: data.isAvailable !== undefined ? data.isAvailable : true,
      discountPercent: data.discountPercent || 0,
      isFeatured: Boolean(data.isFeatured),
      orderCount: 0,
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

    // Approval integrity: material changes to an already-approved listing must
    // be reviewed again before the item stays publicly visible. Editing a
    // rejected or inactive listing resubmits it for review (there is no
    // separate resubmit action in the vendor UI).
    const reviewRequiredFields = [
      "itemName",
      "category",
      "description",
      "price",
      "location",
      "images",
    ];
    const hasReviewableChanges = reviewRequiredFields.some(
      (field) => field in updates
    );
    const requiresReapproval =
      existing.status === "approved" && hasReviewableChanges;
    const isResubmission =
      ["rejected", "inactive"].includes(existing.status) && hasReviewableChanges;
    const isPremium = req.user.subscriptionPlan === "premium";
    const freePlanMessage = `Free plan allows a maximum of ${FREE_PLAN_MAX_ACTIVE_ITEMS} active/pending menu items. Upgrade to Premium to resubmit more items.`;

    if (isResubmission && !isPremium) {
      const activeCount = await menuItems.countDocuments({
        vendorId: req.user.id,
        status: { $in: ["pending", "approved"] },
      });
      if (activeCount >= FREE_PLAN_MAX_ACTIVE_ITEMS) {
        throw new AppError(403, freePlanMessage);
      }
    }

    if (requiresReapproval || isResubmission) {
      updates.status = "pending";
    }

    const updateDocument = { $set: updates };
    if (requiresReapproval || isResubmission) {
      updateDocument.$unset = { reviewedBy: "", reviewedAt: "" };
    }

    const updated = await menuItems.findOneAndUpdate(
      { _id: itemId, vendorId: req.user.id },
      updateDocument,
      { returnDocument: "after" }
    );

    // Concurrent-resubmission guard for the Free plan limit
    if (isResubmission && !isPremium) {
      const postCount = await menuItems.countDocuments({
        vendorId: req.user.id,
        status: { $in: ["pending", "approved"] },
      });
      if (postCount > FREE_PLAN_MAX_ACTIVE_ITEMS) {
        await menuItems.updateOne(
          { _id: itemId, vendorId: req.user.id },
          {
            $set: { status: existing.status },
            $unset: { reviewedBy: "", reviewedAt: "" },
          }
        );
        throw new AppError(403, freePlanMessage);
      }
    }

    return sendSuccess(
      res,
      { item: updated },
      requiresReapproval
        ? "Menu item updated and sent back to admin for approval."
        : "Menu item updated."
    );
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
