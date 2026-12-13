# FIRETRACK

FIRETRACK is a responsive fire-incident reporting and monitoring starter app. It has a browser reporting flow, GPS/map-based location entry, evidence upload, reference-number status checks, an authorized personnel dashboard, a small offline draft queue, and an installable PWA shell.

> **Not an emergency dispatch system.** FIRETRACK does not notify or dispatch emergency services. In immediate danger, contact your verified local emergency service directly. A “Submitted” status confirms only that this server accepted a report; it does not confirm that anyone reviewed it or that responders were dispatched.

## Public GitHub and Vercel demo

The Vercel setup intentionally builds a **frontend-only demo**. `python build_static.py` copies an explicit allowlist into `dist/`; it excludes the Python API, test files, local database, and uploads. The generated `config.js` enables a prominent demo warning and prevents the UI from implying that any report reaches an administrator.

The hosted preview does **not** accept server-side reports, provide a working administrator login, or synchronize reports between users. Browser drafts are local to the same device and are not delivered. The local development app remains available with the Python/SQLite backend by following the instructions below.

Local incident data is kept in `data/`, which `.gitignore` excludes to prevent the database, administrator records, and evidence from being published in a public GitHub repository. Check `git status --ignored` and review every staged file before pushing.

### Deploy this frontend preview

1. Create a **public** GitHub repository, for example `firetrack`.
2. Push only the project source. Do not force-add `data/`, `.env` files, administrator credentials, evidence uploads, or database files.
3. In Vercel, choose **Add New → Project**, import the repository, and deploy. The checked-in `vercel.json` runs `python build_static.py` and publishes only `dist/`.
4. Open the Vercel URL and confirm the **Frontend demo only** banner appears. A report submission cannot be delivered to an admin in this demo.

The GitHub CLI, Vercel CLI, and deployment account credentials are not configured in this workspace. Authenticate to GitHub/Vercel in your browser when creating/importing the repository; never paste tokens, passwords, database URLs, or other secrets into a chat or public repository.

## What this version does—and does not—do

- Uses a Python standard-library HTTP API and SQLite database for **local development only**. This is a deliberate environment-fit deviation from the suggested PHP/Node backend: Python is available here, while Node.js and PHP are not. No Python packages are needed.
- Stores reports in `data/firetrack.sqlite3` and evidence files in the private `data/uploads/` folder. These paths are not served by the web server.
- Hashes personnel passwords with PBKDF2-HMAC-SHA256, uses expiring `HttpOnly`/`SameSite=Strict` session cookies, CSRF tokens, role checks, rate limits, file type/size checks, status-transition checks, and an administrative audit log.
- Offers roles `system_admin`, `emergency_personnel`, and `authorized_verifier`. Account creation is an administrator command-line operation, not a public sign-up form.
- Keeps incident locations and evidence off the public map. The map and private report details require an authorized personnel sign-in; public reference tracking exposes only the report title, status, and timestamps.
- Saves unconfirmed/offline submissions in this browser’s IndexedDB and retries them while the app is open when connectivity returns. A local draft is **not delivered** until the server confirms receipt. An idempotency key prevents duplicate server records if a response is lost.
- Does **not** encrypt drafts in browser storage, provide multi-factor authentication, external notifications, automatic dispatch, service-level guarantees, production-grade monitoring, or a full user-management interface. It is not ready for real emergencies or sensitive personal data.
- Uses Leaflet, OpenStreetMap tiles, OpenStreetMap Nominatim reverse geocoding, and Google Fonts from external services. When a user requests an address lookup, coordinates are sent to Nominatim. Review these providers’ current terms and privacy policies before deployment.

## Run locally

1. Install Python 3.10 or newer and open this folder in VS Code. On Windows, confirm the Python launcher works:

   ```powershell
   py --version
   ```

2. Start the server from the VS Code terminal:

   ```powershell
   py server.py
   ```

   The first start creates the SQLite database and private upload folder. There are no package dependencies or separate frontend build step.

3. Open [http://127.0.0.1:8000](http://127.0.0.1:8000). Use `localhost` or `127.0.0.1` for local browser testing; both are secure contexts for browser geolocation and service-worker features.

4. In a second terminal, provision a personnel account. The password is prompted without echo and must be at least 14 characters:

   ```powershell
   py server.py create-admin --username reviewer --role authorized_verifier
   ```

   Available roles:

   - `system_admin`: administer all incident status transitions and review the audit log.
   - `emergency_personnel`: move incidents into verification, responding, or resolved states as allowed by the transition workflow.
   - `authorized_verifier`: review, verify, or reject reports. A rejection requires a reason.

   There are no default usernames or passwords. Keep the system-administrator account credentials private.

5. Use **Report fire incident** to prepare a report. Location permission is requested only after choosing **Use my location**; alternatively, type an address or click/drag the map pin. Review the report and tick the explicit confirmation box before submitting. The UI shows a tracking reference only after the server responds successfully.

6. Use **Track a report** with the returned `FIRE-YYYY-NNNN` reference. Sign in under **Personnel sign in** to review private report information, use the incident map, inspect evidence downloads, and update statuses.

7. Test offline handling: load the app while online, disconnect the browser/network, prepare and confirm a report, and verify it is labeled **not delivered** and appears in **Reports saved on this device**. Restore connectivity while keeping the app open. The app retries the same idempotency key; a tracking reference appears only after server confirmation.

## Run tests

The test suite uses only the Python standard library and an isolated temporary database:

```powershell
py -m unittest -v test_server.py
```

It exercises server acceptance/idempotency, privacy of public tracking, coordinate validation, personnel role/status controls, evidence access restrictions, and static-file boundaries.

## VS Code and mobile development notes

- Open this folder with **File → Open Folder** in VS Code. Edit `index.html`, `styles.css`, and `app.js`; the Python server serves those files directly.
- The service worker caches only the application shell. API responses and sensitive report data are deliberately not cached by the service worker.
- Browser geolocation and PWA installation on a phone generally require HTTPS. The local HTTP server is intended for same-device development, not as a public or LAN-facing service. Do not expose it to the internet or handle real incident reports over plain HTTP.
- To test on a physical phone, deploy a separate HTTPS development instance under an explicitly configured, access-controlled environment. Do not make the local development server public simply to test mobile layout.
- The interface is responsive. Use browser device emulation for layout checks; test GPS, installability, offline behavior, and camera capture on the actual target device/browser before any authorized deployment.

## Deployment and security checklist

This built-in server and the static Vercel preview are for development/demo use and are not a production hosting stack. Before any real use, have qualified security and emergency-response stakeholders review and replace or harden them. At minimum:

1. Deploy behind maintained HTTPS infrastructure and set `FIRETRACK_SECURE_COOKIES=1`.
2. Set `FIRETRACK_PUBLIC_ORIGIN` to the exact HTTPS origin (for example `https://firetrack.example.org`) and set `FIRETRACK_ALLOWED_HOSTS` to the exact allowed `Host` value(s), comma-separated. Preserve the same-origin deployment; do not enable permissive CORS.
3. Use a production WSGI/ASGI server or a thoroughly reviewed equivalent, add durable shared rate limiting, monitored backups, database/evidence retention and deletion policies, access review, incident-response procedures, and audit-log protection.
4. Put the SQLite database and evidence directory on storage with restrictive operating-system permissions, encrypted backups, tested restoration, and explicit retention. Never place either directory under a static web root.
5. Review authentication policy, session revocation, administrator lifecycle, privacy notices, consent, data-protection law, duplicate-report procedures, and personnel role assignments.
6. Configure only verified emergency contact information for the deployment jurisdiction. This starter app intentionally does not invent emergency phone numbers or claim it contacts them.
7. Configure and test any actual response notifications separately. No notification or dispatch integration is included.
8. Re-check third-party mapping/font terms and data handling. Provide a locally hosted or approved map/geocoding alternative if required.
9. Perform security, accessibility, load, offline/recovery, and operational testing. Treat this code as a prototype, not a certified emergency-response system.

## Project files

- `index.html` — responsive reporting, tracking, map, personnel sign-in, dashboard, and walkthrough UI.
- `styles.css` — responsive layout, visual system, and reduced-motion behavior.
- `app.js` — browser geolocation, map interactions, form validation, evidence preview/upload, tracking, dashboard, IndexedDB drafts, and PWA registration.
- `server.py` — local HTTP/API server, SQLite schema, password/session security, file validation, report lifecycle, role controls, and audit logging.
- `manifest.json`, `service-worker.js`, `offline.html`, `assets/icon.svg` — install metadata, shell caching, offline page, and app icon.
- `test_server.py` — focused API and security workflow tests.
