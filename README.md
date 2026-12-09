# Impact Evidence Platform

An AI-powered field-media intelligence and provenance platform that reconstructs project timelines, identifies before/after evidence pairs, and generates verifiable, evidence-backed reports from unstructured photos and videos.

## Demo video

https://github.com/user-attachments/assets/1d76af40-2a25-43b1-8381-adfab77889a0

A narrated, captioned 4-minute walkthrough of the real running app: sign-in, Cloudinary upload, provenance badges,
location inference, before/after pair review, manual dates, cited Q&A, reports, campaign cards and user management.
Shown with real photos of a construction site at Santon, Isle of Man, by Richard Hoare, Glyn Baker and Gareth James (geograph.org.uk via Wikimedia Commons, CC BY-SA 2.0).

---

## Key Features

- **Provenance-First Metadata**: Distinguishes verified camera metadata (`EXIF`) from `UNKNOWN` metadata. Never invents capture dates or GPS locations.
- **Cloudinary Integration**: Signed direct browser uploads, HMAC-verified webhooks, transformation URLs (face-blurring, responsive thumbnails, video keyframe extraction), and fallback direct ingestion.
- **Multimodal AI Vision & Structured Output**: Supports **Google Gemini** (`response_schema`) and **Anthropic Claude** (official SDK, structured outputs) with Pydantic validation (`Analysis`, `Change`, `Answer`) and prompt-injection defenses. Analysis runs in the background for both Cloudinary and local uploads.
- **Relationship & Pair Discovery**: Spatial (Haversine distance) and visual embedding similarity algorithms to discover duplicate assets and before/after project pairs.
- **Human-in-the-Loop Review**: Review panel in the UI for before/after pairs (`needs_review`, `verified`, `rejected`), per-media stage/date overrides, and audit trail logging. AI checks are advisory and never override a human decision.
- **Traceable Q&A & Reports**: Evidence-backed Q&A and automated Markdown reports that cite source media IDs (`[MEDIA:id]`) and detail data limitations.
- **Modern UI Theme Engine**: Includes 21 themes (`tokyo-night`, `catppuccin`, `nord`, `gruvbox`, `rose-pine`, `solitude`, `vantablack`, etc.) with instant keyboard shortcut switching (`T`).

---

## Quick Start

### 1. Prerequisites
- Python 3.10+
- Virtual environment (`.venv`)

### 2. Installation
```bash
# Clone the repository & set up environment
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Environment Configuration
Copy `.env.example` to `.env` and fill in your keys:
```bash
cp .env.example .env
```

Example `.env` configuration:
```ini
# Cloudinary Configuration
CLOUDINARY_CLOUD_NAME=your_cloud_name
CLOUDINARY_API_KEY=your_api_key
CLOUDINARY_API_SECRET=your_api_secret

# AI Vision & LLM Configuration (optional; Gemini or Anthropic, auto-detected)
AI_API_KEY=your_gemini_or_anthropic_api_key
AI_VISION_MODEL=gemini-2.5-flash   # or e.g. claude-opus-5-5
```

Set `ADMIN_PASSWORD` (min 10 characters) in `.env`. The `admin` account is created from it on start; sign in and add other users from **Account → Users**.

### 4. Running the Application
```bash
# Run FastAPI server with Uvicorn
PYTHONPATH=. uvicorn app.main:app --reload --port 8000
```
Open **[http://localhost:8000](http://localhost:8000)** in your browser.

### 5. Running Tests
```bash
# Execute unit & integration test suite
PYTHONPATH=. pytest
```

---

## API Overview

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/api/login` / `logout` / `me` | `POST` / `POST` / `GET` | Session login (HttpOnly cookie), logout, current user |
| `/api/me/password` | `POST` | Change own password (signs out other sessions) |
| `/api/users` | `GET` / `POST` / `DELETE` | Admin-only user management |
| `/api/projects` | `GET` / `POST` | List all projects or create a new project |
| `/api/projects/{id}/uploads/sign` | `POST` | Generate signed upload parameters for Cloudinary |
| `/api/projects/{id}/uploads/complete` | `POST` | Browser reports a Cloudinary upload (webhook fallback for localhost) |
| `/api/webhooks/cloudinary` | `POST` | Cloudinary notification webhook with HMAC verification |
| `/api/projects/{id}/media` | `GET` / `POST` | List media, or upload an image directly (local mode, de-duplicated by SHA-256) |
| `/api/media/{id}/file` | `GET` | Local file (or redirect to the Cloudinary original) |
| `/api/media/{id}/phase` | `POST` | Set project stage (recorded as `USER`, audited) |
| `/api/media/{id}/capture` | `POST` | Set capture time (recorded as `USER`, audited; re-runs pair discovery) |
| `/api/media/{id}/suggest-project` / `assign` | `GET` / `POST` | Suggest / move media to another project |
| `/api/projects/{id}/timeline` | `GET` | Chronological timeline (dated vs. undated) |
| `/api/projects/{id}/relations` | `GET` | Duplicate / possible-same-site relations |
| `/api/projects/{id}/pairs` | `GET` | Before/after candidate pairs |
| `/api/pairs/{pair_id}/verify` | `POST` | AI comparison of a pair (advisory: never changes review status) |
| `/api/pairs/{pair_id}/review` | `POST` | Human review: `verified` / `rejected` / `needs_review` |
| `/api/projects/{id}/search` | `GET` | Search media, tags, stages and AI analysis |
| `/api/projects/{id}/ask` | `POST` | Evidence-backed Q&A with validated citations |
| `/api/projects/{id}/report` / `report.pdf` | `POST` / `GET` | Traceable Markdown report / PDF export |
| `/api/projects/{id}/campaign` / `derived` | `GET` | Cards from verified pairs / log of derived Cloudinary URLs |

---

## Authentication

Every `/api/*` route requires a signed-in user, except `/api/login` and the Cloudinary webhook (verified by Cloudinary's HMAC signature).
Passwords are stored as salted scrypt hashes; sessions are HMAC-signed HttpOnly, SameSite=Lax cookies (Secure over HTTPS) valid for 7 days.
Repeated failed logins are throttled. Every audit-log entry records the acting user.

---

## Deploying on Render

1. **Web Service** connected to this repository.
   - Build command: `pip install -r requirements.txt`
   - Start command: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
2. **Persistent disk** (paid instance type), mounted at e.g. `/var/data`. The SQLite database, local uploads and the session key live there; without a disk they are wiped on every deploy/restart.
3. **Environment variables**: `DATA_DIR=/var/data`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `CLOUDINARY_CLOUD_NAME`, `CLOUDINARY_API_KEY`,
   `CLOUDINARY_API_SECRET`, `AI_API_KEY`, `AI_VISION_MODEL`, and `CLOUDINARY_NOTIFICATION_URL=https://<your-service>.onrender.com/api/webhooks/cloudinary`.
   Optionally `SESSION_SECRET` (any long random string) instead of the key file on the disk.

---

## Architecture & Technology Stack

- **Backend**: Python 3, FastAPI, SQLite, Pydantic, Pillow, NumPy, HTTPX
- **Media Engine**: Cloudinary SDK & REST API (Transformations, Webhooks, Signed Uploads)
- **AI / VLM Layer**: Google Gemini API & Anthropic Messages API
- **Frontend**: Vanilla JS, HTML5, Custom CSS with 21 Omarchy-inspired color themes
