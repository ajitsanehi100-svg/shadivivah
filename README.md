# Jeevan Saathi

Cloudflare Worker + D1 matrimonial application.

## Current application features
- Email/password registration and login with hashed passwords and secure session cookies
- Member profile editing and private/public visibility
- Public profile search with age, gender, city, language and education filters
- Profile ID lookup and paginated profile results
- Interest requests, accept/decline workflow and messaging after acceptance
- Member report and block actions
- Authenticated admin report dashboard
- Private profile photo storage through Cloudflare R2 (requires bucket setup)
- Member account deletion

## Required Cloudflare resources
1. Worker: `shadivivah`
2. D1 database: `shadivivah`, ID `e3685c7f-0525-4c17-b4ba-127e2acb8422`, binding `db`
3. Static assets binding: `ASSETS`
4. R2 bucket: `jeevan-saathi-photos`, binding `PHOTOS` (create this bucket before deploying)

## Deploy
Run from repository root:
```bash
npx wrangler d1 migrations apply shadivivah --remote
npx wrangler deploy --compatibility-date=2025-01-01
```
Migration `migrations/0002_member_safety_admin.sql` adds the profile creator field, reports, blocks and admin roles. Apply migrations before using the new APIs.

## Grant the first administrator
1. Register a normal account and log in.
2. Open `/api/me` in the same browser session and copy `user.id`.
3. In Cloudflare D1 Console run:
```sql
INSERT INTO admin_roles (user_id, role, created_at)
VALUES ('PASTE_USER_ID_HERE', 'admin', datetime('now'));
```
4. Open `/admin.html` while logged in. The server verifies admin role on every API call.

## Photo storage
Create the R2 bucket named `jeevan-saathi-photos` before deployment. The Worker uses the private `PHOTOS` binding; photos are served through a Worker endpoint, not a public R2 URL.

## External integrations still required before a public production launch
- Email verification and password reset need a transactional email provider and verified sender domain. Neither is configured yet.
- Abuse prevention still needs rate limiting, bot protection, support process, audit logging, backup/restore testing and security/privacy review.
- Photo uploads are private, but a photo moderation workflow is still required before opening uploads to public members.
- First admin provisioning is a manual D1 Console operation as documented above.

## Verification checklist
After deployment:
- `/api/health` returns `{"status":"ok","database":true}`
- Create two separate adult test accounts using different email addresses.
- Edit and publish each profile; verify each appears in search.
- Search by ID, age, gender, city, education and language.
- Send interest from account A; accept from account B; exchange messages.
- Report and block a test profile.
- Upload a JPG/PNG/WebP after R2 is configured.
- Confirm normal members receive 403 from `/api/admin`; admin can open `/admin.html`.
- Test account deletion only with a disposable test account.

Do not use real members' personal information until privacy notices, consent, data retention/deletion and security controls have been reviewed.
