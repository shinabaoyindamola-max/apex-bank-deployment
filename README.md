# Apex Bank

Apex Bank is a mobile-first web wallet prototype with customer and administrator experiences. It is not a Flutter/Firebase banking app and does not connect to regulated payment, investment, or trading services.

## Current features

- Customer registration and login with a unique, database-backed Apex wallet number
- Direct password-based registration and login; the browser may offer to save credentials in its password manager
- Four-digit withdrawal PIN for external-bank withdrawal requests
- Copyable Apex wallet number with the account holder's name displayed immediately after registration
- Case-insensitive Apex recipient lookup by wallet number or phone; it shows the verified name or clearly labels the unverified registered name before transfer confirmation
- Manual deposit instructions using the collection account shown in the customer app; customers may attach a PNG/JPEG payment screenshot for admin review; admins approve deposits before wallet credit
- One-time ₦100 bonus after the first approved deposit of ₦500 or more
- Manual identity-review queue; only the last four digits of an identity document are accepted in the request form
- External-bank transfer requests appear in the Admin review queue; admins send payments externally, then mark requests paid with the bank reference
- Airtime request queue; the amount is held while pending, charged only after an administrator confirms fulfillment, and refunded on rejection
- Investment plan calculator for ₦2,000–₦5,000,000 using the listed plan rates and terms; it does not debit wallets or create investment transactions
- Weekly Apex AI Forex & Crypto scanner access: ₦2,000 deducted from the wallet for 7 days, with an expiry date and manual repurchase
- GroqCloud-powered support answers and H4/H1/M15 chart analysis when configured; customers are informed before prompts or images are sent
- Admin can save the GroqCloud API key locally and test connectivity with a generic, non-customer-data ping
- Customer-owned MT5 demo/real account provisioning and broker-confirmed account data through MetaApi; automated trading is disabled by default
- AI trading subscriptions, loan applications and repayment tracking, community-admin work review/payroll, and school-fee/allowance assistance workflows
- Trading plan catalog, support tickets, ledger, notifications, admin review tools, and audit trail
- Separate customer and admin installable web-app manifests; both use the same backend while retaining role-specific login and API permissions

## Run locally

1. Copy `.env.example` to `.env`.
2. Set a long random `JWT_SECRET` (at least 32 characters). Without one, the app generates an in-memory secret and sessions expire after restart.
3. To enable AI chat and chart analysis, enter the GroqCloud API key in Admin → **Groq API and MetaApi settings**, or set `GROQ_API_KEY` in the local ignored `.env` file. The defaults are `openai/gpt-oss-20b` for chat and `qwen/qwen3.8-27b` for chart images. Use **Test Groq connection** to validate the saved key. Groq's Free plan has rate limits; usage and model access depend on the account's plan. Never put the key in browser code or chat.
4. To connect customer MT5 accounts, enter a trade-enabled MetaApi token in the same local Admin settings and use **Test MetaApi connection**. MetaApi provisioning can be asynchronous; customers can refresh the account status while it provisions and connects. Never put broker credentials or API tokens in browser code or chat.
5. Start the server with `npm start`.
6. Open:
   - Customer app: http://localhost:3000/customer
   - Admin app: http://localhost:3000/admin

The customer and admin experiences have distinct routes (`/customer` and `/admin`) and installable-web-app identities. `render.yaml` configures one Node API service with persistent storage and two independent static sites. Their builds use `build-web-apps.js` to inject the backend's HTTPS origin and produce separate customer and admin bundles; the build fails if no valid HTTPS API origin is supplied. Separate HTTPS origins isolate browser storage, while API role checks remain enforced by the shared backend.

## Render deployment

1. Put this project in a private GitHub repository and connect that repository to Render. Do not upload `.env`, `data/`, customer documents, API credentials, or signing keys.
2. In Render, create a Blueprint from `render.yaml`. The API uses a paid single-instance service and a persistent disk for the SQLite database, uploaded files, and server-side integration settings. Do not scale the API to multiple instances: this application keeps its SQLite database in process memory and does not support concurrent replicas.
3. Configure `ADMIN_USERNAME` and a unique `ADMIN_PASSWORD` in the API service's secret environment settings. Do not put either value in source control or chat. Render generates the JWT and encryption secrets; the backend accepts the generated base64 encryption key.
4. Wait for the API and both static sites to deploy. Verify each generated HTTPS URL, then test customer registration/login and admin login separately. The Blueprint allows the two configured Render origins; if you rename either static service, update `APP_ALLOWED_ORIGINS` to its exact HTTPS origin and redeploy the API.
5. Keep the disk attached, arrange protected backups, and monitor disk usage. The 10 GB disk can fill; uploads and database backups require operational monitoring. Never expose the API's data directory as a static site.

The Blueprint is deployment configuration, not proof of a live deployment. No hosted URL is available until the repository is connected and Render completes the deployments. If Render reports a service-name conflict, choose unique service names and update the static origins in the API configuration before opening the apps to customers.

On Android, the web apps can be installed from their respective HTTPS pages. This project does not yet include signed Android APKs. APK delivery additionally requires an Android build toolchain and a locally created release signing key; never commit the signing key or its passwords. Deposit and external-payment workflows remain admin-reviewed; connecting a payment provider or bank payout service requires that provider's account, credentials, and production webhook/deployment configuration.

On first admin visit, create an administrator locally with a unique password of at least 12 characters. The old built-in demo admin is disabled.

If the admin password is lost, open `/admin` on this computer and choose **Forgot admin password?**. Local recovery is offered only when exactly one active administrator exists; it changes that account's username and password and invalidates existing admin sessions. Anyone with access to this computer can use recovery, so protect the computer and choose a unique password.

## Operational and safety notes

- Wallets and transactions are stored in the file-backed database at `data/smc-bank.db`. Existing customer data is preserved; no legacy records are automatically deleted.
- The previous Dojah and Monnify integrations, endpoints, webhook handling, UI, and configuration have been removed. Identity checks are manual. Deposit credits require an administrator to verify the transfer independently.
- Apex wallet numbers are internal prototype identifiers, not bank-issued accounts. Registered names come from signup and are not independently verified until a manual identity review is completed.
- Deposit requests are reviewed by Apex administration; wallet credit follows approval after the payment reference is confirmed.
- Optional payment screenshots are limited to PNG/JPEG files of 1.5 MB or less, stored outside the public web directory, and served only to authenticated administrators for review. A screenshot is not proof of settlement; administrators must verify deposits against bank records.
- External-bank requests are reviewed by Apex administration. The customer balance remains available while a request is pending; marking a payment sent deducts the amount and fee, while rejection leaves the balance unchanged. Admins must send the payment through their bank service before recording it as paid.
- Apex AI scanner access is a manual weekly wallet purchase. ₦2,000 is debited when purchased, access expires exactly 7 days later, and there is no automatic renewal. Insufficient wallet funds prevent purchase. Chart analysis is blocked when access is inactive.
- Email OTP, email delivery, and password-reset flows have been removed. Customers sign in with their password; there is no password-reset option. The app does not store passwords in browser storage, though the browser may offer its own password manager. Removing email verification and second-factor codes reduces account security; use a unique, strong password and secure the device.
- Customers must create a four-digit withdrawal PIN before requesting an external-bank transfer. Five incorrect PIN attempts lock the PIN for 15 minutes. Administrators record an outgoing bank payment reference when marking a reviewed transfer as paid.
- Airtime amounts are held while requests are pending. Administrators must fulfill the request through an external service before marking it completed.
- The investment page calculates projected amounts from the displayed plan rates and terms; it does not debit funds, create investment positions, or process investment payouts.
- Pressing Ask AI or Analyze sends the question or H4/H1/M15 screenshots to the configured GroqCloud service. Chart reports assess technical analysis, price action, market structure, BOS/CHoCH, breakout/retest, order blocks, FVG, liquidity, support/resistance, and visible RSI/MACD/ADX indicators. Indicators not shown in the screenshots are not inferred. Customers can clear selected screenshots and the report from the page. Do not send passwords, PINs, account numbers, API keys, personal information, or broker credentials. AI responses can be inaccurate and are for general information; chart analysis does not execute trades.
- The GroqCloud API key is read only by the server from the local ignored `.env` file. The app does not expose it to browsers. AI requests are limited to 10 per minute per IP, and each chart image is limited to 1.5 MB.
- The scanner subscription is an internal wallet debit, not a third-party payment. Broker connections and live order execution require a separate trade-enabled MetaApi configuration and customer-owned credentials.
- The MetaApi read-only field is for account inspection only. A trade-enabled token is configured separately and kept server-side in `.env`.
- MetaApi trade-enabled integration is implemented as a server-only configuration. Enter METAAPI_TRADING_TOKEN in Admin integration settings; the customer app creates customer-owned MT5 demo/real account links and reads broker-confirmed account data. Broker provisioning and connection can take time; the account is deployed only after MetaApi accepts it. The app removes the encrypted broker password after provisioning succeeds. Automated trading remains disabled by default.
- Loan applications and supporting documents are encrypted at rest. The 60-day, active-account, mandatory-document, and authorized-admin-disbursement gates are enforced outside the AI. No late-payment fee is applied because no approved rate, maximum charge, or grace period was supplied.
- Loan repayment reminders are delivered to the in-app notification list 24 hours before the due date and after the due date. No automatic late fee or transfer restriction is applied.
- Community work evidence and aid documents are encrypted at rest and available only to authorized admins. Community payroll credits require reviewed work and explicit admin confirmation that funds are available; the headline maximum is hidden until a measurable additional-earnings rule is configured. School-fee assistance is an approved 30% advance paid directly to the institution and repaid in five installments; the ₦1,200 allowance is a repayable two-month advance. Shortlisting is not final funding approval.
- Do not commit `.env` or send API credentials in chat.
- Sample accounts are no longer created on startup. Review any legacy sample records manually before using the database with real customers.

## Tests

```bash
npm test
```
