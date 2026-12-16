# MerkleGuard — Setup Guide

This file covers every step needed to go from a fresh clone to a running application.

---

## 1. Run the Supabase Schema

1. Go to [https://supabase.com](https://supabase.com) and open your project.
2. In the left sidebar click **SQL Editor → New Query**.
3. Open `supabase/schema.sql` from this repository, copy the entire contents, paste into the editor, and click **Run**.
4. The script is idempotent — safe to run again if something changes.

What the schema creates:
- Table `datasets` — dataset metadata per user
- Table `integrity_reports` — integrity comparison results per user
- Row Level Security policies on both tables (each user sees only their own rows)
- Storage bucket `user-files` (private) with per-user folder policies
- Trigger `datasets_set_updated_at` — auto-updates `updated_at` on every row edit

---

## 2. Enable Email Authentication

1. In Supabase go to **Authentication → Providers**.
2. Make sure **Email** is enabled (it is by default).
3. Under **Authentication → Email Templates** you can customise the confirmation and password-reset emails (optional).
4. Under **Authentication → Settings**, set **"Confirm email"** to **Enabled** (recommended for production).

---

## 3. Configure Allowed URLs (REQUIRED for sign-in and password reset)

Supabase blocks redirects to unregistered origins.

1. In Supabase go to **Authentication → URL Configuration**.
2. Set **Site URL** to your primary domain. Examples:
   - Local dev: `http://localhost:8080`
   - GitHub Pages: `https://<your-username>.github.io/MerkleGuard`
3. Under **Redirect URLs** add both:
   - `http://localhost:8080`
   - `https://<your-username>.github.io/MerkleGuard`

> If you skip this step, password-reset emails will redirect to a blocked URL and sign-in after email confirmation will fail.

---

## 4. Run Locally

Requires **Python 3** (or any static file server). Web Crypto needs `localhost` — `file://` won't work.

```bash
# From the project root (MerkleGuard/)
python -m http.server 8080
```

Then open [http://localhost:8080](http://localhost:8080) in your browser.

**Run the test suite** (requires Node.js 20+):

```bash
node tests/run-all.mjs
```

---

## 5. Deploy to GitHub Pages

1. Push the repository to GitHub (all files at the repo root — `index.html` must be at the root).
2. In the GitHub repository go to **Settings → Pages**.
3. Under **Source** select **Deploy from a branch**, choose `main`, folder `/` (root).
4. Click **Save**. GitHub Pages will publish at `https://<username>.github.io/<repo-name>`.
5. Add that URL to Supabase **Authentication → URL Configuration → Redirect URLs** (see step 3).

No build step is required — the app is pure HTML/CSS/ES6 modules.

---

## 6. Install Node.js (for running tests)

The test suite (`node tests/run-all.mjs`) requires Node.js 20 or later.

Download from [https://nodejs.org](https://nodejs.org) — choose the LTS installer.

After installation, verify:
```bash
node --version   # should print v20.x.x or higher
```

Then run:
```bash
node tests/run-all.mjs
```

Expected output: all 28+ tests passing, cross-language parity skipped if `cpp/merkleguard_cli` is not compiled.

---

## 7. Compile the C++ CLI (optional — for cross-language parity tests)

From inside `cpp/`:

```bash
g++ -std=c++17 -O2 -Wall -Wextra -Werror \
  sha256.cpp merkle_tree.cpp proof.cpp integrity_checker.cpp main.cpp \
  -o merkleguard_cli
```

Then re-run `node tests/run-all.mjs` — the parity checks will run automatically.

---

## Summary of Manual Steps

| Step | Where | Required? |
|------|--------|-----------|
| Run `supabase/schema.sql` | Supabase SQL Editor | **Yes** — accounts won't work without it |
| Enable Email auth | Supabase Auth → Providers | **Yes** |
| Add Site URL + Redirect URLs | Supabase Auth → URL Configuration | **Yes** — sign-in fails without it |
| Install Node.js 20+ | nodejs.org | For tests only |
| Compile C++ CLI | `cpp/` with g++ | For parity tests only |
| Push to GitHub, enable Pages | GitHub Settings | For public deployment |
