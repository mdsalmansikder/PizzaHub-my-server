import { Router } from "express";
import { verifyToken } from "../middleware/auth.js";
import { sensitiveLimiter } from "../middleware/rateLimit.js";
import { AppError, asyncHandler, sendSuccess } from "../utils/errors.js";

const router = Router();

const MAX_IMAGE_BYTES = 5 * 1024 * 1024; // 5 MB
const ALLOWED_MIME_TYPES = new Set([
  "image/jpeg",
  "image/jpg",
  "image/png",
  "image/webp",
  "image/gif",
]);

function extractBase64Payload(rawInput) {
  if (typeof rawInput !== "string" || !rawInput.trim()) {
    throw new AppError(422, "imageBase64 is required.");
  }

  const trimmed = rawInput.trim();
  const dataUriMatch = trimmed.match(/^data:([^;]+);base64,(.+)$/);
  if (dataUriMatch) {
    const mimeType = dataUriMatch[1].toLowerCase();
    if (!ALLOWED_MIME_TYPES.has(mimeType)) {
      throw new AppError(
        422,
        "Unsupported image format. Allowed: JPEG, PNG, WEBP, GIF."
      );
    }
    return dataUriMatch[2];
  }

  return trimmed;
}

router.post(
  "/image",
  verifyToken,
  sensitiveLimiter,
  asyncHandler(async (req, res) => {
    const rawImage = req.body?.imageBase64 ?? req.body?.image;
    const base64Data = extractBase64Payload(rawImage);

    if (!/^[A-Za-z0-9+/=]+$/.test(base64Data)) {
      throw new AppError(422, "Malformed base64 image data.");
    }

    const estimatedBytes = Math.floor((base64Data.length * 3) / 4);
    if (estimatedBytes <= 0 || estimatedBytes > MAX_IMAGE_BYTES) {
      throw new AppError(422, "Image size must be between 1 byte and 5 MB.");
    }

    const apiKey = process.env.IMGBB_API_KEY?.trim();
    if (!apiKey) {
      throw new AppError(
        503,
        "ImgBB upload is not configured (missing IMGBB_API_KEY in backend .env). You can paste an image URL or configure IMGBB_API_KEY."
      );
    }

    const formData = new FormData();
    formData.append("key", apiKey);
    formData.append("image", base64Data);
    if (typeof req.body?.fileName === "string" && req.body.fileName.trim()) {
      formData.append("name", req.body.fileName.trim().slice(0, 100));
    }

    const imgbbRes = await fetch("https://api.imgbb.com/1/upload", {
      method: "POST",
      body: formData,
    });

    const imgbbJson = await imgbbRes.json().catch(() => null);

    if (!imgbbRes.ok || !imgbbJson?.success || !imgbbJson?.data?.url) {
      throw new AppError(
        502,
        imgbbJson?.error?.message || "Failed to upload image to ImgBB."
      );
    }

    return sendSuccess(
      res,
      {
        url: imgbbJson.data.url,
        displayUrl: imgbbJson.data.display_url || imgbbJson.data.url,
        deleteUrl: imgbbJson.data.delete_url || null,
      },
      "Image uploaded successfully.",
      201
    );
  })
);

export default router;
