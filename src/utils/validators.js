import { ObjectId } from "mongodb";
import { AppError } from "./errors.js";

export const MENU_STATUSES = ["pending", "approved", "rejected", "inactive"];
export const ORDER_STATUSES = [
  "pending",
  "accepted",
  "preparing",
  "out_for_delivery",
  "delivered",
  "rejected",
  "cancelled",
];
export const USER_ROLES = ["vendor", "customer", "admin"];

export function isValidObjectId(id) {
  return typeof id === "string" && ObjectId.isValid(id) && String(new ObjectId(id)) === id;
}

export function toObjectId(id, label = "ID") {
  if (!isValidObjectId(id)) {
    throw new AppError(400, `Invalid ${label}.`);
  }
  return new ObjectId(id);
}

export function escapeRegex(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function isValidHttpUrl(value) {
  if (typeof value !== "string" || !value.trim()) return false;
  try {
    const parsed = new URL(value.trim());
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

export function validatePasswordStrength(password) {
  if (typeof password !== "string" || password.length < 6) {
    return "Password must be at least 6 characters long.";
  }
  if (!/[A-Z]/.test(password)) {
    return "Password must contain at least one uppercase letter.";
  }
  if (!/[a-z]/.test(password)) {
    return "Password must contain at least one lowercase letter.";
  }
  return null;
}

export function validateMenuItemPayload(body, { partial = false } = {}) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new AppError(400, "Invalid request body.");
  }

  const forbidden = ["vendorId", "_id", "createdAt", "status"];
  for (const field of forbidden) {
    if (field in body && !partial) {
      // ignore or reject? Rejecting status/vendorId tampering on create/update is safer
    }
  }

  const data = {};

  if (!partial || "itemName" in body) {
    if (typeof body.itemName !== "string" || body.itemName.trim().length < 2) {
      throw new AppError(422, "itemName must be at least 2 characters.");
    }
    data.itemName = body.itemName.trim();
  }

  if (!partial || "category" in body) {
    if (typeof body.category !== "string" || body.category.trim().length < 2) {
      throw new AppError(422, "category must be at least 2 characters.");
    }
    data.category = body.category.trim();
  }

  if (!partial || "description" in body) {
    if (typeof body.description !== "string" || body.description.trim().length < 5) {
      throw new AppError(422, "description must be at least 5 characters.");
    }
    data.description = body.description.trim();
  }

  if (!partial || "price" in body) {
    const price = Number(body.price);
    if (!Number.isFinite(price) || price <= 0) {
      throw new AppError(422, "price must be a positive number.");
    }
    data.price = Math.round(price * 100) / 100;
  }

  if (!partial || "location" in body) {
    if (typeof body.location !== "string" || body.location.trim().length < 2) {
      throw new AppError(422, "location must be at least 2 characters.");
    }
    data.location = body.location.trim();
  }

  if (!partial || "images" in body) {
    const rawImages = body.images;
    if (!Array.isArray(rawImages) || rawImages.length === 0) {
      throw new AppError(422, "images must be a non-empty array of valid URLs.");
    }
    const cleanedImages = rawImages.map((img) => {
      if (!isValidHttpUrl(img)) {
        throw new AppError(422, "Every image must be a valid HTTP/HTTPS URL.");
      }
      return img.trim();
    });
    data.images = cleanedImages;
  }

  if ("isAvailable" in body) {
    if (typeof body.isAvailable !== "boolean") {
      throw new AppError(422, "isAvailable must be a boolean.");
    }
    data.isAvailable = body.isAvailable;
  }

  if ("isFeatured" in body) {
    if (typeof body.isFeatured !== "boolean") {
      throw new AppError(422, "isFeatured must be a boolean.");
    }
    data.isFeatured = body.isFeatured;
  }

  if ("discountPercent" in body) {
    const discount = Number(body.discountPercent);
    if (!Number.isFinite(discount) || discount < 0 || discount > 80) {
      throw new AppError(422, "discountPercent must be between 0 and 80.");
    }
    data.discountPercent = Math.round(discount);
  }

  if (partial && Object.keys(data).length === 0) {
    throw new AppError(400, "No valid updatable fields provided.");
  }

  return data;
}

export const MAX_ORDER_LINES = 20;
export const MAX_ITEM_QUANTITY = 99;

function normalizeOrderItems(body) {
  const rawItems = body.items;

  if (rawItems !== undefined) {
    if (!Array.isArray(rawItems) || rawItems.length === 0) {
      throw new AppError(422, "items must be a non-empty array of cart lines.");
    }
    if (rawItems.length > MAX_ORDER_LINES) {
      throw new AppError(
        422,
        `An order cannot contain more than ${MAX_ORDER_LINES} different menu items.`
      );
    }

    const merged = new Map();

    for (const rawLine of rawItems) {
      if (!rawLine || typeof rawLine !== "object" || Array.isArray(rawLine)) {
        throw new AppError(422, "Every cart line must be an object.");
      }

      const itemId = toObjectId(rawLine.itemId, "itemId");
      const quantity = Number(rawLine.quantity);

      if (
        !Number.isInteger(quantity) ||
        quantity < 1 ||
        quantity > MAX_ITEM_QUANTITY
      ) {
        throw new AppError(
          422,
          `quantity must be a whole number between 1 and ${MAX_ITEM_QUANTITY}.`
        );
      }

      const key = String(itemId);
      const existing = merged.get(key);
      const nextQuantity = (existing?.quantity || 0) + quantity;

      if (nextQuantity > MAX_ITEM_QUANTITY) {
        throw new AppError(
          422,
          `quantity must be a whole number between 1 and ${MAX_ITEM_QUANTITY}.`
        );
      }

      merged.set(key, { itemId, quantity: nextQuantity });
    }

    return [...merged.values()];
  }

  // Backward compatibility: the original single-item ordering flow.
  const itemId = toObjectId(body.itemId, "itemId");
  return [{ itemId, quantity: 1 }];
}

export function validateOrderPayload(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new AppError(400, "Invalid request body.");
  }

  const items = normalizeOrderItems(body);

  if (typeof body.deliveryDate !== "string" || !body.deliveryDate.trim()) {
    throw new AppError(422, "deliveryDate is required.");
  }
  const dateValue = body.deliveryDate.trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dateValue)) {
    throw new AppError(422, "deliveryDate must be a valid YYYY-MM-DD date.");
  }
  const parsedDate = new Date(`${dateValue}T00:00:00.000Z`);
  if (
    Number.isNaN(parsedDate.getTime()) ||
    parsedDate.toISOString().slice(0, 10) !== dateValue
  ) {
    throw new AppError(422, "deliveryDate must be a valid calendar date.");
  }

  const today = new Date();
  today.setUTCHours(0, 0, 0, 0);
  if (parsedDate < today) {
    throw new AppError(422, "deliveryDate cannot be in the past.");
  }

  if (
    typeof body.deliveryAddress !== "string" ||
    body.deliveryAddress.trim().length < 5
  ) {
    throw new AppError(422, "deliveryAddress must be at least 5 characters.");
  }

  let message = "";
  if (body.message !== undefined && body.message !== null) {
    if (typeof body.message !== "string") {
      throw new AppError(422, "message must be a string.");
    }
    message = body.message.trim().slice(0, 500);
  }

  return {
    // `itemId` is kept for callers that still expect the legacy single-item shape.
    itemId: items[0].itemId,
    items,
    deliveryDate: parsedDate,
    deliveryAddress: body.deliveryAddress.trim(),
    message,
  };
}

export function validateProfileUpdatePayload(body, currentRole) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new AppError(400, "Invalid request body.");
  }

  const restrictedFields = [
    "role",
    "subscriptionPlan",
    "subscriptionExpiresAt",
    "isBlocked",
    "_id",
    "id",
    "email",
  ];
  for (const field of restrictedFields) {
    if (field in body) {
      throw new AppError(403, `Updating '${field}' is not permitted.`);
    }
  }

  const updates = {};

  if ("name" in body) {
    if (typeof body.name !== "string" || body.name.trim().length < 2) {
      throw new AppError(422, "name must be at least 2 characters.");
    }
    updates.name = body.name.trim();
  }

  if ("image" in body) {
    if (body.image !== null && body.image !== "" && !isValidHttpUrl(body.image)) {
      throw new AppError(422, "image must be a valid HTTP/HTTPS URL.");
    }
    updates.image = body.image ? body.image.trim() : null;
  }

  if ("businessName" in body) {
    if (currentRole !== "vendor") {
      throw new AppError(403, "Only vendors can set businessName.");
    }
    if (typeof body.businessName !== "string" || body.businessName.trim().length < 2) {
      throw new AppError(422, "businessName must be at least 2 characters.");
    }
    updates.businessName = body.businessName.trim();
  }

  if ("bio" in body) {
    if (currentRole !== "vendor") {
      throw new AppError(403, "Only vendors can set bio.");
    }
    if (body.bio !== null && typeof body.bio !== "string") {
      throw new AppError(422, "bio must be a string.");
    }
    updates.bio = body.bio ? body.bio.trim().slice(0, 400) : null;
  }

  if ("location" in body) {
    if (currentRole !== "vendor") {
      throw new AppError(403, "Only vendors can set location.");
    }
    if (
      body.location !== null &&
      body.location !== "" &&
      (typeof body.location !== "string" || body.location.trim().length < 2)
    ) {
      throw new AppError(422, "location must be at least 2 characters.");
    }
    updates.location = body.location ? body.location.trim() : null;
  }

  if (Object.keys(updates).length === 0) {
    throw new AppError(400, "No valid profile fields provided for update.");
  }

  updates.updatedAt = new Date();
  return updates;
}
