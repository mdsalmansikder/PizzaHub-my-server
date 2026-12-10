import { Router } from "express";
import { ObjectId } from "mongodb";
import { getCollections } from "../config/db.js";
import { sanitizeUser, verifyToken } from "../middleware/auth.js";
import { AppError, asyncHandler, sendSuccess } from "../utils/errors.js";
import { validateProfileUpdatePayload } from "../utils/validators.js";

const router = Router();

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

export default router;
