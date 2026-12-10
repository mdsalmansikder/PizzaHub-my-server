import { Router } from "express";
import { getCollections } from "../config/db.js";
import {
  requireAdmin,
  requireCustomer,
  requireVendor,
  verifyToken,
} from "../middleware/auth.js";
import { asyncHandler, sendSuccess } from "../utils/errors.js";

const router = Router();

function toCountsMap(aggResults) {
  const map = {};
  for (const row of aggResults) {
    map[row._id || "unknown"] = row.count;
  }
  return map;
}

// Admin dashboard statistics
router.get(
  "/admin",
  verifyToken,
  requireAdmin,
  asyncHandler(async (_req, res) => {
    const { users, menuItems, orders, transactions } = await getCollections();

    const [
      totalUsers,
      usersByRoleAgg,
      totalMenuItems,
      menuByStatusAgg,
      totalOrders,
      ordersByStatusAgg,
      revenueAgg,
      totalTransactions,
    ] = await Promise.all([
      users.countDocuments({}),
      users
        .aggregate([{ $group: { _id: "$role", count: { $sum: 1 } } }])
        .toArray(),
      menuItems.countDocuments({}),
      menuItems
        .aggregate([{ $group: { _id: "$status", count: { $sum: 1 } } }])
        .toArray(),
      orders.countDocuments({}),
      orders
        .aggregate([{ $group: { _id: "$status", count: { $sum: 1 } } }])
        .toArray(),
      transactions
        .aggregate([
          { $match: { status: { $in: ["completed", "renewed"] } } },
          { $group: { _id: null, total: { $sum: "$amount" } } },
        ])
        .toArray(),
      transactions.countDocuments({}),
    ]);

    const menuByStatus = toCountsMap(menuByStatusAgg);

    return sendSuccess(
      res,
      {
        totalUsers,
        usersByRole: toCountsMap(usersByRoleAgg),
        totalMenuItems,
        pendingMenuApprovals: menuByStatus.pending || 0,
        menuByStatus,
        totalOrders,
        ordersByStatus: toCountsMap(ordersByStatusAgg),
        totalTransactions,
        totalRevenue: revenueAgg[0]?.total || 0,
      },
      "Admin statistics fetched."
    );
  })
);

// Vendor dashboard statistics
router.get(
  "/vendor",
  verifyToken,
  requireVendor,
  asyncHandler(async (req, res) => {
    const { menuItems, orders, transactions } = await getCollections();
    const vendorId = req.user.id;

    const [menuByStatusAgg, ordersByStatusAgg, totalOrders, spentAgg] =
      await Promise.all([
        menuItems
          .aggregate([
            { $match: { vendorId } },
            { $group: { _id: "$status", count: { $sum: 1 } } },
          ])
          .toArray(),
        orders
          .aggregate([
            { $match: { vendorId } },
            { $group: { _id: "$status", count: { $sum: 1 } } },
          ])
          .toArray(),
        orders.countDocuments({ vendorId }),
        transactions
          .aggregate([
            {
              $match: {
                vendorId,
                status: { $in: ["completed", "renewed"] },
              },
            },
            { $group: { _id: null, total: { $sum: "$amount" } } },
          ])
          .toArray(),
      ]);

    const menuByStatus = toCountsMap(menuByStatusAgg);

    return sendSuccess(
      res,
      {
        activeMenuCount: menuByStatus.approved || 0,
        pendingMenuCount: menuByStatus.pending || 0,
        menuByStatus,
        totalOrders,
        ordersByStatus: toCountsMap(ordersByStatusAgg),
        subscriptionPlan: req.user.subscriptionPlan,
        subscriptionExpiresAt: req.user.subscriptionExpiresAt,
        totalSubscriptionSpent: spentAgg[0]?.total || 0,
      },
      "Vendor statistics fetched."
    );
  })
);

// Customer dashboard statistics
router.get(
  "/customer",
  verifyToken,
  requireCustomer,
  asyncHandler(async (req, res) => {
    const { orders } = await getCollections();
    const customerId = req.user.id;

    const [totalOrders, ordersByStatusAgg] = await Promise.all([
      orders.countDocuments({ customerId }),
      orders
        .aggregate([
          { $match: { customerId } },
          { $group: { _id: "$status", count: { $sum: 1 } } },
        ])
        .toArray(),
    ]);

    return sendSuccess(
      res,
      {
        totalOrders,
        ordersByStatus: toCountsMap(ordersByStatusAgg),
      },
      "Customer statistics fetched."
    );
  })
);

export default router;
