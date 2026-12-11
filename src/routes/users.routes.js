import { Router } from "express";
import { ObjectId } from "mongodb";
import { getCollections } from "../config/db.js";
import { sanitizeUser, verifyToken } from "../middleware/auth.js";
import { sensitiveLimiter } from "../middleware/rateLimit.js";
import { AppError, asyncHandler, sendSuccess } from "../utils/errors.js";
import {
  isValidHttpUrl,
  validateProfileUpdatePayload,
} from "../utils/validators.js";

const router = Router();

function toPublicVendor(vendor, itemCount = 0) {
  return {
    id: String(vendor._id || vendor.id),
    name: vendor.name || "",
    businessName: vendor.businessName || vendor.name || "Independent Kitchen",
    image: vendor.image || null,
    bio: vendor.bio || null,
    location: vendor.location || null,
    subscriptionPlan: vendor.subscriptionPlan || "free",
    createdAt: vendor.createdAt || null,
    availablePizzaCount: itemCount,
  };
}

// Public: list active independent vendors
router.get(
  "/vendors",
  asyncHandler(async (_req, res) => {
    const { users, menuItems } = await getCollections();
    const vendorDocs = await users
      .find({ role: "vendor", isBlocked: { $ne: true } })
      .sort({ createdAt: -1 })
      .toArray();

    const counts = await menuItems
      .aggregate([
        { $match: { status: "approved", isAvailable: { $ne: false } } },
        { $group: { _id: "$vendorId", count: { $sum: 1 } } },
      ])
      .toArray();

    const countMap = new Map(counts.map((c) => [String(c._id), c.count]));
    const vendors = vendorDocs.map((v) =>
      toPublicVendor(v, countMap.get(String(v._id || v.id)) || 0)
    );

    return sendSuccess(res, { vendors }, "Vendors fetched.");
  })
);

// Public: get single vendor profile + available approved pizzas
router.get(
  "/vendors/:id",
  asyncHandler(async (req, res) => {
    const { id } = req.params;
    const { users, menuItems } = await getCollections();

    const query = ObjectId.isValid(id)
      ? { $or: [{ _id: new ObjectId(id) }, { id }], role: "vendor" }
      : { id, role: "vendor" };

    const vendorDoc = await users.findOne(query);
    if (!vendorDoc || vendorDoc.isBlocked) {
      throw new AppError(404, "Vendor restaurant not found.");
    }

    const vendorIdStr = String(vendorDoc._id || vendorDoc.id);
    const items = await menuItems
      .find({
        vendorId: vendorIdStr,
        status: "approved",
        isAvailable: { $ne: false },
      })
      .sort({ createdAt: -1 })
      .toArray();

    const vendor = toPublicVendor(vendorDoc, items.length);
    const enrichedItems = items.map((item) => ({
      ...item,
      vendorName: vendor.businessName,
      vendorPlan: vendor.subscriptionPlan,
    }));

    return sendSuccess(
      res,
      { vendor, items: enrichedItems },
      "Vendor profile fetched."
    );
  })
);

router.get(
  "/me",
  verifyToken,
  asyncHandler(async (req, res) => {
    return sendSuccess(res, { user: req.user }, "Profile fetched.");
  })
);

router.patch(
  "/me",
  verifyToken,
  asyncHandler(async (req, res) => {
    const updates = validateProfileUpdatePayload(req.body, req.user.role);
    const { users } = await getCollections();

    const filter = ObjectId.isValid(req.user.id)
      ? { _id: new ObjectId(req.user.id) }
      : { id: req.user.id };

    const result = await users.findOneAndUpdate(
      filter,
      { $set: updates },
      { returnDocument: "after" }
    );

    if (!result) {
      throw new AppError(404, "User not found.");
    }

    return sendSuccess(
      res,
      { user: sanitizeUser(result) },
      "Profile updated successfully."
    );
  })
);

// Authenticated Customer: submit a vendor application
router.post(
  "/vendor-apply",
  verifyToken,
  sensitiveLimiter,
  asyncHandler(async (req, res) => {
    if (req.user.role === "vendor") {
      throw new AppError(400, "Your account is already an approved vendor.");
    }
    if (req.user.role === "admin") {
      throw new AppError(403, "Admin accounts cannot apply as a vendor.");
    }
    if (req.user.vendorApplicationStatus === "pending") {
      throw new AppError(409, "Your vendor application is already pending review.");
    }

    const {
      businessName,
      ownerName,
      phone,
      address,
      location,
      bio,
      category,
      image,
    } = req.body || {};

    if (typeof businessName !== "string" || businessName.trim().length < 2) {
      throw new AppError(422, "Restaurant Name must be at least 2 characters.");
    }
    if (typeof location !== "string" || location.trim().length < 2) {
      throw new AppError(422, "City / Location must be at least 2 characters.");
    }
    if (
      address !== undefined &&
      address !== "" &&
      (typeof address !== "string" || address.trim().length < 4)
    ) {
      throw new AppError(422, "Restaurant Address must be at least 4 characters.");
    }
    if (image !== undefined && image !== null && image !== "" && !isValidHttpUrl(image)) {
      throw new AppError(422, "Restaurant image must be a valid HTTP/HTTPS URL.");
    }

    const { users } = await getCollections();
    const filter = ObjectId.isValid(req.user.id)
      ? { _id: new ObjectId(req.user.id) }
      : { id: req.user.id };

    const application = {
      businessName: businessName.trim(),
      ownerName:
        typeof ownerName === "string" && ownerName.trim().length >= 2
          ? ownerName.trim()
          : req.user.name || "",
      email: req.user.email,
      phone: typeof phone === "string" ? phone.trim().slice(0, 40) : "",
      address: typeof address === "string" ? address.trim().slice(0, 200) : "",
      location: location.trim(),
      category:
        typeof category === "string" && category.trim()
          ? category.trim().slice(0, 80)
          : "Artisan Pizzeria",
      bio: typeof bio === "string" ? bio.trim().slice(0, 400) : "",
      image: typeof image === "string" && image.trim() ? image.trim() : null,
      appliedAt: new Date(),
    };

    const updateSet = {
      vendorApplicationStatus: "pending",
      vendorApplication: application,
      updatedAt: new Date(),
    };
    if (typeof image === "string" && image.trim()) {
      updateSet.image = image.trim();
    }

    const updated = await users.findOneAndUpdate(
      filter,
      { $set: updateSet },
      { returnDocument: "after" }
    );

    if (!updated) {
      throw new AppError(404, "User not found.");
    }

    return sendSuccess(
      res,
      { user: sanitizeUser(updated) },
      "Vendor application submitted and pending admin approval.",
      201
    );
  })
);

export default router;
