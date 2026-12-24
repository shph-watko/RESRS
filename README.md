# RESRA — Reignwood Emergency & Safety Reporting System

Production-oriented incident reporting app on Cloudflare Workers, D1 and R2.

## Production URLs

- Public incident report: https://resrs.mywebapp.website/
- Staff dashboard: https://resrs.mywebapp.website/dashboard

## Cloudflare resources

- Worker: `resrs`
- D1 database: `resrs` (binding: `DB`)
- R2 bucket: `resrs-uploads` (binding: `UPLOADS`)

## Deploy

```bash
npm install
npm run check
npx wrangler d1 migrations apply resrs --remote
npm run deploy
```

The production Worker expects two secrets (already provisioned for the production service):
- `ADMIN_PASSWORD_HASH`: PBKDF2-SHA-256 fallback hash for migration/bootstrap. The active admin hash is stored in D1 table `staff_auth`.
- `SESSION_SECRET`: high-entropy signing secret.

For a new environment, create the secrets with `npx wrangler secret put ADMIN_PASSWORD_HASH` and `npx wrangler secret put SESSION_SECRET`.

## Security

- Password verification is server-side using PBKDF2-SHA-256 at 100,000 iterations, the current Cloudflare Workers Web Crypto limit. The active hash is stored in D1 `staff_auth`; plaintext credentials are never stored. For stronger password hashing, move authentication to a managed identity provider.
- Signed staff cookies are HttpOnly, Secure and SameSite=Strict.
- Failed login attempts are recorded for operational visibility, but there is no automatic lockout. Use a strong password and limit dashboard access to trusted staff.
- Public report input is validated server-side.
- Photos are stored in a private R2 bucket and only delivered to authenticated staff.
- Staff-only data (items 16–19) is stored separately from public report fields.

## Public user guide and tracking

- The public site includes a formal step-by-step guide at `/guide` and privacy-limited report tracking at `/track`.
- Public tracking uses the report number and returns only the report number, status, and timestamps. It does not disclose reporter identity, incident descriptions, staff notes, or evidence.
- Item 11 accepts up to 10 image/video attachments: JPG, PNG, WEBP, MP4, WEBM, and MOV. Images are limited to 5 MB each, videos to 20 MB each, and all files together to 50 MB.
- The staff dashboard includes monthly report trends, incident-category analytics, status tabs, search across report number/project/company/location/department/reporter/description, date and incident-type filters, and paginated results.

## Report deletion

- Staff can permanently delete a report from its detail dialog. The action requires an explicit confirmation and deletes its D1 report, attachment metadata, audit rows, and R2 photo objects.
- Deletion is irreversible. If an R2 cleanup request fails after the database deletion, the API reports the number of photo objects needing cleanup.

## Form and print

The public form follows FM-SHE-FO-13 items 1–15. Items 16–19 are editable only from the staff dashboard. Staff can print a FM-SHE-FO-13-style Letter-size incident report. All attached photos (up to 10, within the 12 MB total upload limit) are grouped together at the top of page 2; investigation content continues below or onto following pages when required.

## Tests

- `npm run check` validates Worker syntax.
- `npm test` runs Worker smoke tests against isolated D1/R2 fakes, including D1-backed staff authentication and the 10-file image/video upload limit.
- `npm run test:print` checks the Letter-size FM-SHE-FO-13 print layout and verifies that all three test photos appear together on page 2. Python Playwright and Chromium must be installed in the environment.
