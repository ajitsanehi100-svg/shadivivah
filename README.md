# Jeevan Saathi

Cloudflare Worker + D1 matrimonial application.

## Current application features
- Email/password registration and login with hashed passwords and secure session cookies
- Expanded matrimonial profiles: religion, caste/sub-caste, marital status, height, lifestyle, family background, career/income, horoscope basics and partner preferences
- Photo URL with private/member/public visibility controls
- Member profile editing and private/public visibility
- Public profile search with age, gender, city, language and education filters
- Profile ID lookup and paginated profile results
- Interest requests, accept/decline workflow and messaging after acceptance
- Member report and block actions
- Authenticated admin report dashboard
- Member account deletion

## Wedding car booking module (feature branch)\n- New route: `/car.html` — Uttar Pradesh vehicle discovery, free car-owner registration, vehicle listing, booking requests and customer booking history.\n- Owner registrations are held as `pending` until an administrator approves them in `/admin.html`; only approved owners' active vehicles appear publicly.\n- Booking requests support direct-to-owner payment or an online-payment preference. Direct payments are recorded as `pay_direct`; online payments remain `pending` until a payment gateway is configured. No card/payment credentials are collected by this module.\n- Apply the new `migrations/0004_wedding_car_marketplace.sql` migration before using the car APIs. The migration creates isolated tables and does not alter existing matrimonial tables.\n- Account deletion explicitly removes associated car bookings, vehicles and owner registration.\n\n## Required Cloudflare resources
1. Worker: `shadivivah`
2. D1 database: `shadivivah`, ID `e3685c7f-0525-4c17-b4ba-127e2acb8422`, binding `db`
3. Static assets binding: `ASSETS`

## Deploy
Run from repository root:
```bash
npx wrangler d1 migrations apply shadivivah --remote
npx wrangler deploy --config=wrangler.jsonc --compatibility-date=2025-01-01
```
Apply migrations in order, including `0004_wedding_car_marketplace.sql`. `0002_member_safety_admin.sql` adds the profile creator field, reports, blocks and admin roles. `0003_full_matrimonial_profiles.sql` adds detailed marriage fields and search indexes.

## Grant the first administrator
1. Register a normal account and log in.
2. Open `/api/me` in the same browser session and copy `user.id`.
3. In Cloudflare D1 Console run:
```sql
INSERT INTO admin_roles (user_id, role, created_at)
VALUES ('PASTE_USER_ID_HERE', 'admin', datetime('now'));
```
4. Open `/admin.html` while logged in. The server verifies admin role on every API call.

## File uploads
Profile photo uploads are currently disabled. The application uses D1 for account, profile, interest, and message data; no R2 bucket is required.

## External integrations still required before a public production launch
- Email verification and password reset need a transactional email provider and verified sender domain. Neither is configured yet.
- Abuse prevention still needs rate limiting, bot protection, support process, audit logging, backup/restore testing and security/privacy review.
- First admin provisioning is a manual D1 Console operation as documented above.

## Verification checklist
After deployment:
- `/api/health` returns `{"status":"ok","database":true}`
- Create two separate adult test accounts using different email addresses.
- Edit and publish each profile; verify each appears in search.
- Search by ID, age, gender, city, education, language, religion, caste, marital status and photo availability; verify profile details open.
- Send interest from account A; accept from account B; exchange messages.
- Test report and block APIs using two disposable accounts.
- Confirm normal members receive 403 from `/api/admin`; admin can open `/admin.html`.
- Test account deletion only with a disposable test account.

Do not use real members' personal information until privacy notices, consent, data retention/deletion and security controls have been reviewed.

## Free membership policy
All core member features are intended to remain free. No paid VIP gate or subscription check is used. Featured placement should be governed by transparent moderation/profile-quality rules, not payment. Photo URLs are externally hosted; image upload/storage is not included in this D1-only deployment.
