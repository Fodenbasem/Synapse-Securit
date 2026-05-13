# SilentN0va Cyber-Intelligence Hub

A professional cybersecurity dashboard built with Python and Streamlit, featuring spam detection, attack log analytics, and malware file scanning.

## Run & Operate

- `cd cyber-dashboard && streamlit run app.py` — run the Streamlit dashboard (port 8000)
- `pnpm --filter @workspace/api-server run dev` — run the API server (port 5000)
- `pnpm run typecheck` — full typecheck across all packages
- `pnpm run build` — typecheck + build all packages
- `pnpm --filter @workspace/api-spec run codegen` — regenerate API hooks and Zod schemas from the OpenAPI spec
- `pnpm --filter @workspace/db run push` — push DB schema changes (dev only)
- Required env: `DATABASE_URL` — Postgres connection string

## Stack

- **Dashboard:** Python 3.11, Streamlit 1.57, Plotly Express, Pandas, NLTK, joblib, hashlib, requests
- **API:** pnpm workspaces, Node.js 24, TypeScript 5.9, Express 5
- **DB:** PostgreSQL + Drizzle ORM
- **Validation:** Zod (`zod/v4`), `drizzle-zod`
- **API codegen:** Orval (from OpenAPI spec)
- **Build:** esbuild (CJS bundle)

## Where things live

- `cyber-dashboard/app.py` — main Streamlit application (all 3 tools)
- `cyber-dashboard/.streamlit/config.toml` — dark theme + server config
- `cyber-dashboard/models/` — place `spam_model.pkl` + `vectorizer.pkl` here for ML mode
- `lib/api-spec/openapi.yaml` — OpenAPI source of truth
- `lib/db/src/schema/` — Drizzle DB schema

## Architecture decisions

- Streamlit app runs independently of the Node.js monorepo; it is a self-contained Python project in `cyber-dashboard/`.
- Spam Guard gracefully degrades to keyword heuristics when no joblib model is present, so the app is always usable.
- CORS and XSRF protection are disabled in Streamlit config so it works behind Replit's reverse proxy.
- VirusTotal API key is user-supplied at runtime (text input), never stored server-side.
- SHA-256 hashing is done entirely in Python's built-in `hashlib` — no external dependency.

## Product

**SilentN0va Cyber-Intelligence Hub** has three tools accessible from the sidebar:

1. **Spam Guard** — Paste any message; the app pre-processes it (lowercase, URL removal, NLTK stopwords) and classifies it as spam or clean. Loads a trained scikit-learn model from `models/` if present, otherwise uses keyword heuristics.
2. **Cyber Analytics** — Upload a cybersecurity attack CSV and explore interactive Plotly charts: top targeted IPs, attack category pie chart, protocol bar chart, and an attack-over-time or heatmap chart. Supports protocol filtering.
3. **Malware Scanner** — Upload any file; computes SHA-256 + MD5 hashes, checks against a local mock threat database, and optionally queries VirusTotal's API with a user-provided key.

## User preferences

_Populate as you build — explicit user instructions worth remembering across sessions._

## Gotchas

- Streamlit must have `enableCORS = false` and `enableXsrfProtection = false` to work behind Replit's mTLS proxy.
- The `models/` directory must contain both `spam_model.pkl` and `vectorizer.pkl` for ML classification; without them the app silently falls back to heuristics.
- Port 8080 is unavailable in this environment; Streamlit uses port 8000.

## Pointers

- See the `pnpm-workspace` skill for workspace structure, TypeScript setup, and package details
