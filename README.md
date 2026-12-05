# Jeevan Saathi — free-tier matrimonial app starter

A responsive website/PWA starter for an Indian matchmaking service. It includes a polished landing page, sample profile discovery/filter UI, a profile registration preview, language selector scaffolding, a static admin dashboard preview, PWA install metadata/offline shell, and an initial Supabase schema.

## Important status

This is a **front-end prototype**, not a live matrimonial service yet. Sample profiles are fictional preview data. Registration, login, OTP, photo upload, messaging, interest requests, moderation and admin actions are not connected to a live backend. Do not collect real personal information until the backend, policies, privacy notice and security review are completed.

## Run locally

Open `index.html` in a browser, or serve the folder using any static web server. For PWA service-worker testing, use localhost or HTTPS.

## Free-tier deployment plan

1. Create a GitHub repository and upload the contents of this folder.
2. In Cloudflare, create a Pages project connected to that GitHub repository. Use the repository root as the build directory; no build command is required and the output directory is `/` (root).
3. Create a Supabase project on the Free plan.
4. In Supabase SQL Editor, review and apply `supabase/schema.sql`. Treat this as a starting point only; it requires security review and additional policies/RPCs before production.
5. Add Supabase URL and anon key to a future client integration. Never put a service-role key in browser code.
6. Create private photo storage with strict policies, moderation and size/type limits. Avoid public buckets for private matrimonial photos.
7. Add verified email or phone auth. SMS OTP may incur charges; use email auth for the zero-cost prototype.
8. Add server-side admin authorization, audit logs, rate limits, abuse handling, backups and a tested account deletion process.

## Android

The site is PWA-ready. On Android, open the deployed HTTPS site in Chrome and choose **Install app** / **Add to Home screen**. This gives an installable app-like experience without a Play Store listing. A Play Store release requires a separate Android wrapper/build, developer verification and a one-time registration fee for full distribution.

## Languages

The header has a language selector and starter translations for navigation in several Indian languages. Full all-screen translation requires a reviewed translation catalogue for every supported language, including correct fonts, plural rules, date/number formats and right-to-left layout for Urdu. Do not claim full multilingual coverage until all screens and user-generated content flows are translated and tested.

## Before public launch

- Obtain Indian legal/privacy review, including applicable data-protection obligations and child-safety controls; enforce 18+ registration.
- Create clear Terms, Privacy Policy, consent and retention/deletion rules.
- Keep exact birth date, phone, email, income and family information private by default; expose only what a member explicitly chooses.
- Do not expose admin roles or service keys in the client.
- Add profile/photo moderation, report/block workflows, fraud prevention and support escalation.
- Configure backups and a recovery plan; free-tier services may pause, impose quotas or change terms.

## Free-tier caveat

Free plans are suitable for a prototype or small pilot, not unlimited production. Supabase Free currently lists 500 MB database, 1 GB file storage, 50,000 monthly active users and project pausing after one week of inactivity. Cloudflare Pages static asset hosting has a free tier. Limits and terms change; check provider pricing before launch. Domains, SMS, email delivery at scale, app-store distribution and higher storage/bandwidth may cost money.
