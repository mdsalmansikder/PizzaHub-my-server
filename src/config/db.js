import { MongoClient } from "mongodb";

export const DEFAULT_DB_NAME = "a09assairmentdata";

let client = null;
let connectPromise = null;
let indexesEnsured = false;

export function getDbName() {
  return process.env.DB_NAME || DEFAULT_DB_NAME;
}

export async function connectToMongoDB() {
  const uri = process.env.MONGODB_URI;
  if (!uri) {
    throw new Error("MONGODB_URI is required to connect to MongoDB.");
  }

  if (client && connectPromise) {
    await connectPromise;
    return client;
  }

  client = new MongoClient(uri, {
    maxPoolSize: 10,
    serverSelectionTimeoutMS: 10000,
  });

  connectPromise = client
    .connect()
    .then(async () => {
      await ensureIndexes(client.db(getDbName()));
      return client;
    })
    .catch((err) => {
      client = null;
      connectPromise = null;
      throw err;
    });

  await connectPromise;
  return client;
}

export async function getDb() {
  const connectedClient = await connectToMongoDB();
  return connectedClient.db(getDbName());
}

export async function getCollections() {
  const db = await getDb();
  return {
    db,
    users: db.collection("users"),
    menuItems: db.collection("menuItems"),
    orders: db.collection("orders"),
    transactions: db.collection("transactions"),
    jwks: db.collection("jwks"),
  };
}

export async function ensureIndexes(db) {
  if (indexesEnsured) return;
  try {
    const users = db.collection("users");
    const menuItems = db.collection("menuItems");
    const orders = db.collection("orders");
    const transactions = db.collection("transactions");

    await Promise.all([
      users.createIndex({ email: 1 }, { unique: true, sparse: true }),
      users.createIndex({ role: 1 }),
      users.createIndex({ isBlocked: 1 }),

      menuItems.createIndex({ vendorId: 1, status: 1 }),
      menuItems.createIndex({ status: 1, category: 1, location: 1 }),
      menuItems.createIndex({ status: 1, price: 1 }),
      menuItems.createIndex({ createdAt: -1 }),
      menuItems.createIndex({ itemName: "text", description: "text" }),

      orders.createIndex({ customerId: 1, createdAt: -1 }),
      orders.createIndex({ vendorId: 1, createdAt: -1 }),
      orders.createIndex({ itemId: 1 }),
      orders.createIndex({ status: 1 }),
      orders.createIndex({ orderGroupId: 1 }),
      orders.createIndex(
        { orderNumber: 1 },
        { unique: true, sparse: true }
      ),

      transactions.createIndex({ vendorId: 1, createdAt: -1 }),
      transactions.createIndex(
        { stripeSessionId: 1 },
        { unique: true, sparse: true }
      ),
      transactions.createIndex({ stripeSubscriptionId: 1 }, { sparse: true }),
      transactions.createIndex({ stripeEventId: 1 }, { unique: true, sparse: true }),
    ]);
    indexesEnsured = true;
  } catch (error) {
    console.warn("Warning: Failed to ensure some MongoDB indexes:", error.message);
  }
}

export async function closeMongoDB() {
  if (client) {
    await client.close();
    client = null;
    connectPromise = null;
    indexesEnsured = false;
  }
}
