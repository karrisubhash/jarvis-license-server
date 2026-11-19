# Jarvis license server

Decides who may use the copies of Jarvis you give out. You create a username and password for
each person on the admin page; their Jarvis signs in once and then checks in every 5 minutes.
Disable or delete them and their Jarvis stops at its next check-in.

- **Admin page:** https://jarvis-license-7fpb.onrender.com/admin
- **Admin login:** in `data/jarvis_secrets/license_admin.txt` on the admin's PC (never commit it)
- **Hosting (all free, no card):**
  - Server: [Render](https://dashboard.render.com/web/srv-dbve02brjlhs73bm3tag) free web service
    `jarvis-license`, Singapore, deployed automatically from this repo's `main` branch.
  - Database: Supabase Postgres (project `ggrgornoampnhlskfvqn`, Tokyo), schema `jarvis_license`
    (tables `users`, `sessions`, `audit`). Not in `public`, so Supabase's web API can't reach it;
    row level security is on as well. Browse it in Supabase → Table Editor → schema `jarvis_license`.
  - Keep-alive: `.github/workflows/keepalive.yml` calls `/healthz/db` daily, because Supabase pauses
    a free project after 7 days without activity (repository variable `LICENSE_SERVER_URL`).
- Keys for running these (Render API key, database password) are in
  `data/jarvis_secrets/hosting_keys.txt` on the admin's PC.

## Day to day (admin page)

| To... | Do this | Takes effect |
|---|---|---|
| Give someone access | **Add a user**, then send them the password shown (it's shown once) | Immediately |
| Cut someone off, reversibly | **Disable** | Their next check-in (≤ 5 min) |
| Remove someone for good | Type their username, **Delete** | Their next check-in |
| Kick a device (e.g. a lost laptop) | **Sign out** next to the device | Next check-in; they can sign in again with the password |
| Kick all their devices and change the password | **New password** | Next check-in |
| Time-limited access | **Set expiry** (days from today; 0 = never) | When it expires |
| Limit laptops per person | **Devices** when creating (default 2) | Next sign-in |

The **Recent activity** list shows sign-ins, failed passwords and every admin action.

## What the person you share Jarvis with does

1. Install Jarvis (see GETTING_STARTED.md), with `license.enabled: true` in `app/config/settings.yaml`.
2. Put **their own** AI key in `.env` (e.g. a free Groq key). Your keys are never shared.
3. Start Jarvis: it asks for the username and password once. `python -m app.main --login` switches
   accounts, `--logout` signs the device out, `--check` shows the sign-in status.

## Limits, honestly

- The kill switch works when the user's Jarvis can reach the server. Offline, it keeps working for
  `offline_grace_hours` (12 by default) after its last check-in, then stops.
- Jarvis is Python source, so a technically skilled user could edit out the check. This keeps honest
  users honest and lets you revoke access; it is not copy protection.
- Disabling a user stops their Jarvis, not their AI key (it's theirs).
- Render's free server sleeps after 15 minutes without requests and takes about a minute to wake.
  While anyone has Jarvis open, its check-ins keep it awake. Signing in waits up to 75 s for it;
  starting Jarvis doesn't wait (it works offline for a moment and checks again 90 s later).
- Render's 750 free hours a month are shared by every free service in the workspace (sleeping time
  doesn't count). One always-awake service uses ~744.
- Supabase free: 500 MB database, paused after 7 idle days (the daily keep-alive prevents that).

## Updating the server

```powershell
cd license_server
python -m venv .venv; .\.venv\Scripts\pip install -r requirements.txt pytest httpx
.\.venv\Scripts\python -m pytest -q tests      # SQLite; set LICENSE_TEST_DATABASE_URL to also test Postgres
git push                                       # Render deploys main automatically
```

Server settings are Render environment variables (Render dashboard → jarvis-license → Environment):
`ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH` (make one with `python manage.py hash-password`), `SECRET_KEY`,
`CHECK_INTERVAL_S`, `DATABASE_URL` (Supabase *Session pooler* string, password URL-encoded),
`DATABASE_SCHEMA`. Changing the admin password = set a new `ADMIN_PASSWORD_HASH`.

Without `DATABASE_URL` the server uses a SQLite file instead (`LICENSE_DB`), optionally copied to Azure
Blob Storage (`BACKUP_CONNECTION_STRING`); `deploy.py` deploys that variant to Azure App Service.
