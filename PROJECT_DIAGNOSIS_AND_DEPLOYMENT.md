# SmartRoad — Diagnosis, Fixes, and Deployment Guide

This document explains what was wrong with the project, what was changed, how the
pieces fit together, how to run it locally, and exactly how to deploy it on Render.

> **Nothing was deployed, committed, pushed, or changed in GitHub/Render.**
> The MongoDB database was **not** dropped, reset, or migrated. Live data was only
> read through the existing public API.

---

## 1. What SmartRoad is (plain-language summary)

SmartRoad is a civic complaint system:

- A **citizen** registers, logs in, and submits a road/infrastructure problem with a
  photo and GPS location.
- The complaint goes into **MongoDB**.
- An **admin** sees all complaints, assigns a department, changes the status, and
  uploads an "after repair" photo.
- Citizens get **notifications**, can **upvote** issues, view a **public city map**,
  and download a **PDF receipt**.
- A **Groq AI chatbot** answers questions, and an optional **AI vision** call checks
  uploaded photos.

The project uses a **two-service architecture**:

```
Browser
  │
  ├── Static frontend  (HTML/CSS/JS)  →  Render Static Site
  │        https://smartroadmanagement-1.onrender.com
  │
  └── REST API (FastAPI)              →  Render Web Service
           https://smartroadmanagement.onrender.com
                    │
                    ├── MongoDB Atlas / MongoDB
                    ├── Google OAuth
                    └── Groq API
```

This separation is intentional and was preserved. The backend does **not** need to
serve the frontend in production, but it can serve `frontend/index.html` as a local
fallback.

---

## 2. Problems that were found

| # | Problem | Impact |
|---|---------|--------|
| 1 | Groq chat used `llama-3.3-70b-versatile`, which Groq retired on 2026-08-16 | Chatbot returned a "model does not exist" error |
| 2 | Groq vision used `llama-3.2-11b-vision-preview`, retired on 2025-04-14 | Photo analysis could not work |
| 3 | CORS used `allow_origins=["*"]` together with `allow_credentials=True` | Invalid/unsafe browser CORS behavior |
| 4 | Google OAuth had no `state` parameter | Login CSRF / callback abuse risk |
| 5 | Google login could take over a normal password account with the same username | Account takeover risk |
| 6 | Google-created accounts used the email address as their password hash | Predictable credentials |
| 7 | Password login was allowed for pure Google accounts | Confusing and unsafe login path |
| 8 | `download_pdf` used `ObjectId(id)` directly and returned raw exception text | Bad IDs produced 500s and leaked internals |
| 9 | PDF used the `Arial` font, which `fpdf2` does not bundle | PDF generation could fail |
| 10 | `requirements.txt` was missing `fpdf2`, `qrcode`, and `Pillow` | PDF endpoint failed on a clean install |
| 11 | Admin status update converted `HTTPException` into a generic 500 | 404/400 errors were hidden |
| 12 | Department filter built an invalid duplicate `$ne` query | Admin "unassigned" filtering could fail |
| 13 | Several frontend templates used `c.category.replace(...)` and `c.status.replace(...)` without null checks | Older/incomplete DB records could crash the dashboard |
| 14 | Complaint/notification text was inserted with `innerHTML` unescaped | Stored XSS risk |
| 15 | Public map sent only one status/priority value for grouped filters | "Pending / Verified" and "Urgent / High" filters were wrong |
| 16 | Chat sent the newest user message twice | The AI received duplicate messages |
| 17 | Map tiles used a CARTO endpoint that now shows "API KEY REQUIRED" | Map appeared broken in testing |
| 18 | Frontend showed generic errors instead of the backend's message | Users could not tell why login/registration failed |
| 19 | `Verified` status was missing from the citizen progress steps | Progress bar could show a negative width |
| 20 | Public map markers were not attached to the map if the cluster plugin failed to load | Markers could silently disappear |

---

## 3. Files changed / added

### Changed

| File | What changed |
|------|--------------|
| `backend/main.py` | Security, CORS, health checks, validation, Groq models, Google OAuth, PDF, error handling, root redirect |
| `backend/requirements.txt` | Added `fpdf2`, `qrcode[pil]`, `Pillow` |
| `frontend/index.html` | API override, error messages, null-safe rendering, XSS escaping, map filters, chat duplicate fix, OSM tiles, token guards |
| `.gitignore` | Ignores local venvs, `.env` files, and Python cache files |

### Added

| File | Purpose |
|------|---------|
| `backend/.env.example` | Placeholder-only environment template (no real secrets) |
| `PROJECT_DIAGNOSIS_AND_DEPLOYMENT.md` | This document |

### Not changed

- MongoDB data, collections, indexes, or database name (`smartcity_roads`).
- GitHub repository settings, branches, or commits.
- Render services, environment variables, or build settings.
- `backend/vercel.json` (legacy file, harmless to keep).

---

## 4. Important fixes explained simply

### 4.1 Backend root URL

Before, visiting `https://smartroadmanagement.onrender.com/` returned raw JSON.
Now it:

1. Redirects to `FRONTEND_URL` when that variable is set.
2. Otherwise serves `frontend/index.html` if the file is present.
3. Otherwise returns a small JSON status message.

This keeps the two-service architecture while making the backend URL friendlier.

### 4.2 CORS

Browsers reject `Access-Control-Allow-Origin: *` when cookies/credentials are
allowed. The backend now:

- Uses an explicit list of allowed origins.
- Also allows any `localhost` / `127.0.0.1` port for local development.
- Only enables credentials when the origin list is not `*`.

### 4.3 Google OAuth

The flow is now:

1. Frontend calls `GET /auth/google/url`.
2. Backend returns a Google URL containing a signed, 10-minute `state` value.
3. Google redirects to `GET /auth/google/callback?code=...&state=...`.
4. Backend verifies `state`, exchanges the code, reads the Google profile, and
   redirects to the frontend with `#google_token=...` or `#google_error=...`.

Account safety rules:

- A Google login **cannot** take over an existing password account.
- A Google login **cannot** take over a different Google account with the same
  username.
- Google-only accounts get a random, unusable password hash and cannot use the
  password login form.
- New Google usernames are made unique automatically.

### 4.4 Groq models

Defaults are now:

- Chat: `openai/gpt-oss-120b`
- Vision: `qwen/qwen3.8-27b`

Both can be overridden with `GROQ_MODEL` and `GROQ_VISION_MODEL`.

### 4.5 PDF receipts

`fpdf2` only bundles the core Helvetica font, so the PDF now uses `Helvetica`
instead of `Arial`. Invalid IDs return `400`, missing reports return `404`, and
unexpected failures return a clean `500` without leaking internals.

### 4.6 Frontend safety and reliability

- All user/admin text inserted into HTML is escaped.
- Missing `category`, `status`, `location`, `timeline`, `department`, or `created_at`
  values no longer crash the UI.
- Backend error messages are shown in toasts.
- Login/registration buttons report the real reason for failure.
- Chat history no longer duplicates the newest message.
- Public map filters send grouped values, e.g. `status=Pending,Verified` and
  `priority=Urgent,High`.
- Map tiles now use OpenStreetMap, which does not require an API key.

---

## 5. Database recovery status

**Status: untouched and working.**

What was verified:

- The live backend can read the existing database.
- `GET https://smartroadmanagement.onrender.com/complaints/public` returned real
  complaint data, including example ID `6a756ea739a8d022a81f6dbb`.
- The database name used by the code is `smartcity_roads` (configurable via
  `DB_NAME`).

What was **not** done:

- No collections were dropped or reset.
- No migration was run.
- No indexes were changed.
- No live documents were written or deleted by this work.

Local tests used an in-memory mock database (`mongomock-motor`) so that no real
data was touched.

If the live database ever becomes unreachable, the `/health` endpoint reports
`"database": { "connected": false }` instead of crashing the whole app.

---

## 6. Google Login status

**Status: code fixed; full end-to-end login still needs one manual Google test.**

Verified:

- The live callback route is reachable.
- A deliberately invalid Google code redirects to the frontend with
  `#google_error=token_exchange_failed`, proving the callback and redirect logic run.
- The new `/auth/google/url` endpoint generates a URL with a signed `state`.
- The callback rejects a bad/missing `state` with `#google_error=invalid_state`.
- The redirect URI is derived from the request when `GOOGLE_REDIRECT_URI` is blank.

Not verified:

- A real Google account completing consent and returning a real token.
- This cannot be done without a real browser login and the correct Google Cloud
  redirect URI configuration.

Required Google Cloud settings are listed in section 10.

---

## 7. Groq / AI status

**Status: model names fixed; success depends on a valid Groq key.**

The live error was:

```json
{"detail":"Groq Error: The model `llama-3.3-70b-versatile` does not exist or you do not have access to it."}
```

That model was retired. The code now defaults to currently supported models.
However, the existing live Groq key may still lack access or may need to be
replaced. A real chat/vision success test requires a valid `GROQ_API_KEY`.

If Groq is not configured:

- `/api/chat` returns `503` with a friendly message.
- `/api/analyze-image` returns `503`.
- The rest of the app keeps working.

---

## 8. Local setup

### Prerequisites

- Python 3.11 or newer (the project pins `python-3.11.9` for Render).
- A MongoDB instance (local or Atlas) **or** just use the mock test script.
- Optional: a Groq API key and Google OAuth credentials.

### 8.1 Backend

From the repository root:

```powershell
cd backend
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
```

Edit `backend/.env` and fill in real values. Then run:

```powershell
uvicorn main:app --reload --host 127.0.0.1 --port 8000
```

On macOS/Linux:

```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn main:app --reload --host 127.0.0.1 --port 8000
```

Check:

- API docs: <http://127.0.0.1:8000/docs>
- Health: <http://127.0.0.1:8000/health>

### 8.2 Frontend

From the repository root:

```powershell
python -m http.server 5500 --directory frontend
```

Then open <http://localhost:5500>.

The frontend automatically calls `http://127.0.0.1:8000` when the page is served
from `localhost` or `127.0.0.1`, and the production backend otherwise.

To point it at a custom backend, define this **before** the main script runs:

```html
<script>window.SMARTROAD_API_URL = "https://your-backend.example.com";</script>
```

### 8.3 Local test commands

A quick syntax check:

```powershell
python -m py_compile backend/main.py
```

A full local API smoke test can be run with the temporary mock-DB script used
during this work (not part of the repository). It exercises registration, login,
complaints, admin updates, notifications, PDFs, CORS, Google URL/state, and chat
error handling without touching a real database.

---

## 9. Render deployment (exact settings — do not change anything until ready)

There are **two Render services**.

### 9.1 Backend — Web Service

| Setting | Value |
|---------|-------|
| Type | Web Service |
| Repository | your GitHub repository |
| Root Directory | `backend` |
| Runtime | Python 3.11 (matches `backend/runtime.txt`) |
| Build Command | `pip install -r requirements.txt` |
| Start Command | `uvicorn main:app --host 0.0.0.0 --port $PORT` |
| Health Check Path | `/health` |
| Auto-Deploy | your choice |

### 9.2 Frontend — Static Site

| Setting | Value |
|---------|-------|
| Type | Static Site |
| Repository | the same GitHub repository |
| Root Directory | `frontend` |
| Build Command | *(leave empty)* |
| Publish Directory | `.` |

Alternative: leave Root Directory empty and set Publish Directory to `frontend`.

There is no frontend build step. `frontend/index.html` is a single self-contained
file that loads Tailwind, Leaflet, Chart.js, and Phosphor icons from CDNs.

### 9.3 URLs used by the code

| Purpose | URL |
|---------|-----|
| Frontend | `https://smartroadmanagement-1.onrender.com` |
| Backend | `https://smartroadmanagement.onrender.com` |
| Google callback | `https://smartroadmanagement.onrender.com/auth/google/callback` |

If you use different Render URLs, update `FRONTEND_URL`, `CORS_ORIGINS`, and the
Google Cloud redirect URI.

---

## 10. Environment variables

### Backend (Render → Environment)

| Name | Required | Example / default | Notes |
|------|----------|-------------------|-------|
| `SECRET_KEY` | **Yes** | long random string | Signs JWTs and OAuth state. Changing it logs everyone out. |
| `MONGODB_URI` | **Yes** | `mongodb+srv://...` | Use your existing Atlas connection string. |
| `DB_NAME` | No | `smartcity_roads` | Keep the existing database name. |
| `FRONTEND_URL` | **Yes** | `https://smartroadmanagement-1.onrender.com` | No trailing slash. |
| `CORS_ORIGINS` | Recommended | `https://smartroadmanagement-1.onrender.com` | Comma-separated. Blank uses safe defaults. |
| `GOOGLE_CLIENT_ID` | For Google login | `...apps.googleusercontent.com` | From Google Cloud Console. |
| `GOOGLE_CLIENT_SECRET` | For Google login | secret | Never commit this. |
| `GOOGLE_REDIRECT_URI` | Optional | `https://smartroadmanagement.onrender.com/auth/google/callback` | If blank, derived from the request. |
| `GROQ_API_KEY` | For AI | `gsk_...` | From console.groq.com. |
| `GROQ_MODEL` | Optional | `openai/gpt-oss-120b` | Chat model. |
| `GROQ_VISION_MODEL` | Optional | `qwen/qwen3.8-27b` | Vision model. |
| `ENVIRONMENT` | Optional | `production` | Use `development` locally. |
| `MAX_UPLOAD_MB` | Optional | `10` | Per-image upload limit. |

Generate a strong secret with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

### Google Cloud Console

Under **APIs & Services → Credentials → OAuth 2.0 Client**:

**Authorized JavaScript origins**

- `https://smartroadmanagement-1.onrender.com`
- `http://localhost:5500`
- `http://127.0.0.1:5500`

**Authorized redirect URIs**

- `https://smartroadmanagement.onrender.com/auth/google/callback`
- `http://localhost:8000/auth/google/callback`
- `http://127.0.0.1:8000/auth/google/callback`

Important: the callback belongs to the **backend** host, not the frontend host.

### Frontend

No environment variables are required. Optional runtime override:

```html
<script>window.SMARTROAD_API_URL = "https://your-backend.example.com";</script>
```

---

## 11. Testing results

### API smoke tests

**47 / 47 checks passed** using FastAPI + an in-memory mock MongoDB.

Covered:

- Root redirect
- `/health`
- Registration (including duplicate username)
- Login and wrong-password rejection
- `/users/me` authentication
- Complaint creation with an image
- Latitude/longitude validation
- Public complaints and grouped multi-value filters
- `/my-complaints/`
- Admin-only access control
- Upvotes
- Invalid ObjectId → `400`
- Missing complaint → `404`
- Admin status update and notification creation
- Invalid status rejection
- Notification read
- Resolve with after-repair image
- PDF generation (`%PDF` header)
- Bad PDF ID → `400`
- Chat `503` without a Groq key
- Google URL generation with `state`
- Redirect URI derivation
- Invalid OAuth state rejection
- OAuth state verification (valid accepted, tampered/empty rejected)
- Category allowlist enforcement
- AI-analysis sanitization for stored XSS
- CORS allow/deny behavior
- Security headers

### Browser tests (local frontend + local backend)

- Homepage renders with no console errors.
- Registration succeeds and shows "Account created safely."
- Login succeeds and opens the correct dashboard.
- Admin dashboard loads metrics, charts, and the complaints table.
- Admin management modal opens with correct details and timeline.
- Admin status update works and refreshes the table.
- Detail modal opens with timeline, map, and upvote controls.
- Citizen dashboard renders complaint cards correctly.
- Public city map loads with OpenStreetMap tiles.
- Grouped map filters send `status=Pending,Verified` and
  `priority=Urgent,High`.
- Chat sends the message once and shows a friendly error when Groq is not configured.
- Wrong-password login shows the backend message "Incorrect password."

Expected console errors during negative tests:

- `401` for an intentionally wrong password.
- `503` for chat without a Groq key.

### Not verified

- A real Google consent/token exchange.
- A real successful Groq chat or vision response.
- Writes against the live production MongoDB.
- The live Render deployment after redeploying.

---

## 12. Remaining manual steps (checklist)

- [ ] **Rotate/confirm `SECRET_KEY` on Render.** Production startup now refuses
      to run with a missing or placeholder `SECRET_KEY`. Set a long random value
      (32+ characters) in production.
- [ ] Confirm `MONGODB_URI` points at the existing database and `DB_NAME` is
      `smartcity_roads`.
- [ ] Set `FRONTEND_URL=https://smartroadmanagement-1.onrender.com`.
- [ ] Set `CORS_ORIGINS` if you use any origin other than the defaults.
- [ ] Add the Google redirect URIs and JavaScript origins listed in section 10.
- [ ] Set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` on Render.
- [ ] Set `GROQ_API_KEY` and confirm the key can access
      `openai/gpt-oss-120b` and `qwen/qwen3.8-27b`.
- [ ] Commit the changed files and push to GitHub.
- [ ] Redeploy the backend Web Service.
- [ ] Redeploy the frontend Static Site (it has no build step).
- [ ] Open `/health` and confirm `"status": "ok"` and database connected.
- [ ] Test a real Google login from the deployed frontend.
- [ ] Test chat and image analysis with the deployed backend.
- [ ] Test PDF download from a real complaint.
- [ ] Confirm the public map, filters, and complaint submission on the deployed site.

---

## 13. Quick troubleshooting

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| `403` / CORS error in browser | Frontend origin missing from `CORS_ORIGINS` | Add the exact origin (scheme + host, no trailing slash) |
| Google `redirect_uri_mismatch` | Google Console URI differs from `GOOGLE_REDIRECT_URI` or derived URL | Add the exact callback URI in Google Console |
| `invalid_state` after Google login | `SECRET_KEY` changed between URL creation and callback, or the state expired | Retry; keep `SECRET_KEY` stable |
| Chat says model does not exist | Groq model retired or key lacks access | Set `GROQ_MODEL` to a supported model and check the key |
| PDF fails | Missing `fpdf2`/`qrcode`/`Pillow` | Redeploy after the updated `requirements.txt` |
| Dashboard shows empty/invalid dates | Old documents missing fields | UI now handles this; optionally backfill data |
| Map tiles blank | CDN/network blocked | OpenStreetMap tiles require outbound HTTPS |

---

## 14. Final notes

- The backend still accepts the existing database documents; no schema migration
  is required.
- `libpass[bcrypt]` is intentionally kept because it provides the `passlib` module
  used by the code. Do not replace it with plain `passlib` without testing.
- `backend/vercel.json` is a legacy deployment file. It does not affect Render and
  can be left in place.
- The local `backend/venv` folder was created only for testing and is ignored by
  Git.
