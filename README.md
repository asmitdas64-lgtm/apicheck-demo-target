# Demo Vulnerable Target Project (`sample`)

Intentionally vulnerable demo repository for testing **APICheck** (GitHub Actions SAST + SCA + Secret Scanning, or on-demand `/api/v1/scan-remote`).

> **Note:** All API keys, tokens, and credentials in this repository are **fake placeholder values** created solely for security scanner testing.

## Contents
* `src/config/secrets.py` — Fake hardcoded API keys (AWS, Stripe, Google, GitHub, Slack, DB URI, high-entropy token) + insecure `pickle.loads`
* `src/routes/users.js` — Sample Express routes with SQLi, XSS, command injection, weak MD5 hashing, and hardcoded JWT secret
* `requirements.txt` — Outdated Python packages with known CVEs for Trivy SCA detection
* `.github/workflows/security.yml` — Self-contained GitHub Actions pipeline that runs all 3 scanners and POSTs findings to APICheck

## Run with GitHub Actions
1. Create a new GitHub repository and push the contents of this `sample/` folder to `main`.
2. In the GitHub repo, go to **Settings → Secrets and variables → Actions** and add:
   * `PORTAL_INGEST_URL` = `https://<your-tunnel-url>/api/v1/ingest`
   * `PORTAL_INGEST_SECRET` = `github_actions_webhook_secret_9988`
3. Push a commit to `main` (or trigger manually from the **Actions** tab via `workflow_dispatch`).
