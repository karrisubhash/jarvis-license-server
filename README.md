# Jarvis license server

Decides who may use the copies of Jarvis you give out. You create a username and password for
each person on the admin page; their Jarvis signs in once and then checks in every 5 minutes.
Disable or delete them and their Jarvis stops at its next check-in.

- **Admin page:** https://jarvis-license-krbe22.azurewebsites.net/admin
- **Admin login:** in `data/jarvis_secrets/license_admin.txt` on the admin's PC (never commit it)
- **Hosting:** Azure App Service, free F1 plan, Korea Central, resource group `jarvis-license-rg`.
  The database is a small SQLite file copied to Blob Storage (`jarvislicense442b9c`, container
  `license`) after every change, because the free plan's disk is wiped when the app restarts.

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
- The free plan allows 60 CPU minutes a day and sleeps when idle (the first request after a quiet
  period takes ~20-30 s; Jarvis waits up to 30 s). Fine for a few dozen people. If it outgrows that:
  `az appservice plan update -g jarvis-license-rg -n jarvis-license-plan-kr --sku B1` (~US$13/month).

## Updating the server

```powershell
cd license_server
python -m venv .venv; .\.venv\Scripts\pip install -r requirements.txt pytest httpx
.\.venv\Scripts\python -m pytest -q tests      # 10 tests
.\.venv\Scripts\python deploy.py               # builds with Linux packages and uploads (needs `az login`)
```

Server settings are App Service application settings (Azure portal → the app → Environment variables):
`ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH` (make one with `python manage.py hash-password`), `SECRET_KEY`,
`CHECK_INTERVAL_S`, `LICENSE_DB`, `BACKUP_CONNECTION_STRING`. Changing the admin password = set a new
`ADMIN_PASSWORD_HASH`.
