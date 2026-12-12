# PizzaHub Backend Server

Official backend API server for **PizzaHub** (Assignment 9), built with **Node.js**, **Express.js (v5)**, **MongoDB Atlas**, **Better Auth + JWT (JWKS)**, **Stripe Subscriptions**, and **ImgBB** image upload.

---

## Tech Stack

- **Runtime:** Node.js (ESM)
- **Framework:** Express.js v5
- **Database:** MongoDB Atlas (`mongodb` official driver, database: `a09assairmentdata`)
- **Authentication & JWT:** Better Auth (`better-auth`, `@better-auth/mongo-adapter`, `jwt()` plugin) + `jose` JWKS verification
- **Payments:** Stripe (`stripe`) — **Vendor Premium subscription only**
- **Image Hosting:** ImgBB REST API (server-side proxy)
- **Security:** Role-based access control, blocked-user enforcement, `express-rate-limit`, strict CORS, input validation

---

## Features & API Modules

1. **Authentication & JWT (`/api/auth/*`)**: Email/password registration & login, Google OAuth, session cookie cache, and JWT issuance via Better Auth (`/api/auth/token`, `/api/auth/jwks`). Public Admin registration is strictly blocked.
2. **Users & Profile (`/api/users/*`)**: Fetch authenticated user profile and update permitted fields (`name`, `image`, `businessName` for vendors). Role, subscription, and block fields cannot be modified.
3. **Menu Items (`/api/menu-items/*`)**:
   - Public browse with search (`itemName` / `description`), `category` & `location` filters, price sorting (`price_asc`, `price_desc`), and pagination. Only `approved` items are returned publicly.
   - Vendor CRUD with strict ownership checks and **Free plan max 3 active/pending items** enforcement (unlimited for Premium).
4. **Orders (`/api/orders/*`)**:
   - Customers can place orders on approved items (cannot order their own items), view own orders, and cancel `pending` orders.
   - Vendors can view orders for their items and `accept` or `reject` `pending` orders.
   - **No Stripe payment** on customer pizza orders.
5. **Admin Management (`/api/admin/*`)**: Search/filter users, view user details, block/unblock users, approve/reject/deactivate menu items, view platform orders & transactions.
6. **Stripe Vendor Subscription (`/api/stripe/*`)**: Server-side Checkout Session creation for Vendors, verified raw-body webhook handler (`checkout.session.completed`, `invoice.payment_succeeded`, `customer.subscription.deleted`, `invoice.payment_failed`) with idempotency protection and `transactions` persistence.
7. **ImgBB Image Upload (`/api/upload/image`)**: Validates image format/size and uploads via server-side `IMGBB_API_KEY`.
8. **Dashboard Statistics (`/api/stats/*`)**: Real MongoDB aggregation statistics for Admin, Vendor, and Customer dashboards.

---

## MongoDB Collections & Indexes (`a09assairmentdata`)

- **`users`**: Better Auth user records + `role` (`vendor` | `customer` | `admin`), `isBlocked`, `businessName`, `subscriptionPlan` (`free` | `premium`), `subscriptionExpiresAt`.
  - Indexes: `{ email: 1 }` (unique), `{ role: 1 }`, `{ isBlocked: 1 }`
- **`menuItems`**: `vendorId`, `itemName`, `category`, `description`, `price`, `location`, `images`, `status` (`pending` | `approved` | `rejected` | `inactive`), `createdAt`.
  - Indexes: `{ vendorId: 1, status: 1 }`, `{ status: 1, category: 1, location: 1 }`, `{ status: 1, price: 1 }`, `{ createdAt: -1 }`, text index `{ itemName: "text", description: "text" }`
- **`orders`**: `itemId`, `vendorId`, `customerId`, `deliveryDate`, `deliveryAddress`, `message`, `status` (`pending` | `accepted` | `rejected` | `cancelled`), `createdAt`.
  - Indexes: `{ customerId: 1, createdAt: -1 }`, `{ vendorId: 1, createdAt: -1 }`, `{ itemId: 1 }`, `{ status: 1 }`
- **`transactions`**: `vendorId`, `plan`, `amount`, `currency`, `stripeSessionId`, `stripeSubscriptionId`, `stripeEventId`, `status`, `createdAt`.
  - Indexes: `{ vendorId: 1, createdAt: -1 }`, `{ stripeSessionId: 1 }` (unique), `{ stripeSubscriptionId: 1 }`, `{ stripeEventId: 1 }` (unique)

---

## Authentication, JWT & Role Verification Flow

1. Client registers (`POST /api/auth/sign-up/email`) or signs in (`POST /api/auth/sign-in/email` or Google OAuth).
2. Password strength is enforced (minimum 6 characters, at least 1 uppercase and 1 lowercase letter). Public `role: "admin"` registration is rejected with `403`.
3. Client obtains a JWT from Better Auth (`GET /api/auth/token`) and sends `Authorization: Bearer <token>` to backend APIs.
4. `verifyToken` middleware verifies the JWT signature, expiry, issuer, and audience against Better Auth's JWKS (`/api/auth/jwks` or local `jwks` collection), loads the user from MongoDB `users`, checks `isBlocked`, and auto-downgrades expired `premium` subscriptions.
5. Role middleware (`requireAdmin`, `requireVendor`, `requireCustomer`) and route-level ownership checks enforce server-side authorization.

---

## API Endpoints

### Health & Auth
- `GET /` — API status
- `GET /api/health` — Server + MongoDB ping health check
- `ALL /api/auth/*` — Better Auth endpoints (sign-up, sign-in, session, token, jwks, Google OAuth)

### Users & Upload
- `GET /api/users/me` — *(Auth)* Get current user profile
- `PATCH /api/users/me` — *(Auth)* Update `name`, `image`, `businessName` (vendors only)
- `POST /api/upload/image` — *(Auth)* Upload base64 image to ImgBB

### Menu Items
- `GET /api/menu-items?search=&category=&location=&sort=price_asc|price_desc|newest&page=1&limit=12` — *(Public)* Browse/search approved menu items
- `GET /api/menu-items/:id` — *(Public)* Get single approved menu item
- `GET /api/menu-items/vendor/my-items` — *(Vendor)* List own menu items
- `POST /api/menu-items` — *(Vendor)* Create menu item (Free plan max 3 active/pending)
- `PATCH /api/menu-items/:id` — *(Vendor Owner)* Update own menu item
- `DELETE /api/menu-items/:id` — *(Vendor Owner)* Delete own menu item

### Orders
- `POST /api/orders` — *(Customer)* Place an order on an approved item
- `GET /api/orders/my-orders` — *(Customer)* List own orders
- `GET /api/orders/vendor-orders` — *(Vendor)* List orders for vendor's items
- `GET /api/orders/:id` — *(Owner Customer / Owner Vendor / Admin)* Get order details
- `PATCH /api/orders/:id/cancel` — *(Owner Customer)* Cancel a `pending` order
- `PATCH /api/orders/:id/status` — *(Owner Vendor)* Accept or reject a `pending` order

### Admin
- `GET /api/admin/users?search=&role=&page=1&limit=20` — *(Admin)* List/search/filter users
- `GET /api/admin/users/:id` — *(Admin)* Get user details
- `PATCH /api/admin/users/:id/block` — *(Admin)* Block or unblock user
- `GET /api/admin/menu-items?status=&search=&page=1&limit=20` — *(Admin)* List all menu items
- `PATCH /api/admin/menu-items/:id/status` — *(Admin)* Approve, reject, or deactivate menu item
- `GET /api/admin/orders` — *(Admin)* List platform orders
- `GET /api/admin/transactions` — *(Admin)* List platform transactions

### Stripe (Vendor Premium Subscription)
- `POST /api/stripe/create-checkout-session` — *(Vendor)* Create Stripe Checkout Session
- `GET /api/stripe/subscription-status` — *(Vendor)* Get subscription status & transactions
- `POST /api/stripe/webhook` — *(Stripe Raw Body)* Verified webhook handler

### Dashboard Statistics
- `GET /api/stats/admin` — *(Admin)* Platform-wide aggregations
- `GET /api/stats/vendor` — *(Vendor)* Vendor menu, order, and subscription stats
- `GET /api/stats/customer` — *(Customer)* Customer order stats

#### Example Request / Response (`POST /api/menu-items`)
```json
// Request
{
  "itemName": "Margherita Classica",
  "category": "Classic",
  "description": "Wood-fired pizza with fresh mozzarella and basil.",
  "price": 14.99,
  "location": "Dhaka",
  "images": ["https://i.ibb.co/example/margherita.jpg"]
}

// Response (201 Created)
{
  "success": true,
  "message": "Menu item created and pending admin approval.",
  "data": {
    "item": {
      "_id": "...",
      "vendorId": "...",
      "itemName": "Margherita Classica",
      "status": "pending"
    }
  }
}
```

---

## Environment Variables

See `.env.example`:
- `PORT`
- `NODE_ENV`
- `MONGODB_URI`
- `DB_NAME` (`a09assairmentdata`)
- `CLIENT_URL`
- `BETTER_AUTH_URL`
- `BETTER_AUTH_SECRET`
- `JWT_ISSUER` (optional; defaults to `BETTER_AUTH_URL`)
- `JWT_AUDIENCE` (optional; defaults to `BETTER_AUTH_URL`)
- `GOOGLE_CLIENT_ID`
- `GOOGLE_CLIENT_SECRET`
- `STRIPE_SECRET_KEY`
- `STRIPE_WEBHOOK_SECRET`
- `STRIPE_PREMIUM_PRICE_ID` (optional; defaults to server-side `$19.99/month` price)
- `IMGBB_API_KEY`

Better Auth signs access JWTs with its managed JWKS keys in MongoDB; `jose` verifies the signature, expiration, issuer, and audience on protected APIs. Issuer and audience default to the same Better Auth base URL used when signing. The optional `JWT_ISSUER` and `JWT_AUDIENCE` overrides are applied to both token issuance and verification. There is no separate `JWT_SECRET`, token-exchange service, or refresh-token implementation; browser sessions remain Better Auth cookie sessions, and the frontend obtains short-lived Bearer JWTs from `/api/auth/token`.

### Google OAuth Setup (Local)

In [Google Cloud Console](https://console.cloud.google.com/auth/clients), create an OAuth client with type **Web application** and configure:

- Authorized JavaScript origin: `http://localhost:3000`
- Authorized redirect URI: `http://localhost:8000/api/auth/callback/google`

Set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in the backend `.env` only. These are server-side Better Auth credentials; do not put them in frontend or `NEXT_PUBLIC_` variables. Google may require configuring the OAuth consent screen and adding test users while the app is in testing mode.

Better Auth validates OAuth state and the Google ID token, including its audience and issuer. Existing accounts are implicitly linked only when Google returns a verified matching email and the existing PizzaHub account has a verified email. Linking does not overwrite existing user profile data or roles.

For production, set `MONGODB_URI`, `BETTER_AUTH_URL`, and `BETTER_AUTH_SECRET` in Vercel. `BETTER_AUTH_URL` must be the HTTPS backend origin, and `BETTER_AUTH_SECRET` must be at least 32 characters. Set `CLIENT_URL` to `https://pizza-hub-my-client.vercel.app` (or your deployed frontend origin). Production auth cookies use `SameSite=None; Secure` for cross-origin requests; browser clients must send credentials.

---

## Installation & Local Run

```bash
npm install
cp .env.example .env
# Fill in your real credentials in .env
npm run dev
```

## Testing

```bash
npm test
```
Tests run against an isolated test database (`DB_NAME=a09assairmentdata_test`) so production data is never touched.

## Build

```bash
npm run build
```
The build script runs Node.js syntax checks across all JavaScript source and test files.

## Deployment (Vercel)

1. Push the repository to GitHub (ensure `.env` is not committed).
2. Import the repository into Vercel (`vercel.json` routes all requests to `index.js`).
3. Configure these variables on the **backend Vercel project**:
   - `MONGODB_URI` and `DB_NAME` for the same database used by registration and sign-in.
   - `BETTER_AUTH_URL=https://pizza-hub-my-server.vercel.app`
   - `CLIENT_URL=https://pizza-hub-my-client.vercel.app`
   - `BETTER_AUTH_SECRET` (stable, random, and at least 32 characters)
   - Stripe and ImgBB variables required by the existing features.
4. Configure the **frontend Vercel project** with `NEXT_PUBLIC_API_URL=https://pizza-hub-my-server.vercel.app`. This public variable is embedded at build time, so redeploy after changing it. `NEXT_PUBLIC_SERVER_URL` remains a supported legacy alias.
5. Configure the Stripe Webhook endpoint to `https://pizza-hub-my-server.vercel.app/api/stripe/webhook`.

The backend uses secure `SameSite=None` cookies in production, credentialed CORS for `CLIENT_URL`, and one trusted Vercel proxy hop. Do not set `BETTER_AUTH_SECRET` in the frontend project.

---

## Project Links

- **Frontend Repository:** `<add-frontend-repo-url>`
- **Backend Repository:** `<add-backend-repo-url>`
- **Live Site:** `<add-live-site-url>`
