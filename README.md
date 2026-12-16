# Threat Intel Digest

Zero-cost nightly pipeline: GitHub Actions (11:00 PM IST) → RSS + CISA KEV ingestion → Gemini cross-source verification and deep-dive analysis → static site in `/docs` (GitHub Pages) → headline-only Gmail digest.

## Directory tree

```
threat-intel-digest/
├── .github/
│   └── workflows/
│       └── daily_digest.yml      # cron 30 17 * * * + workflow_dispatch
├── docs/                         # served by GitHub Pages
│   ├── .nojekyll
│   ├── index.html                # generated archive (search + category/severity filters)
│   ├── articles/                 # generated, one page per incident, never overwritten
│   │   └── 2026-12-15-example-slug.html
│   └── data/
│       └── incidents.json        # persistent history (source of truth for the index)
├── src/
│   ├── main.py                   # pipeline (build / email stages)
│   └── templates.py              # index, article, email HTML
├── .gitignore
├── requirements.txt
└── README.md
```

## How it works

1. **Ingest**: BleepingComputer, The Hacker News, Krebs, Dark Reading, CISA Advisories (RSS) plus the CISA KEV JSON feed. Only items from the last 24 hours are kept. A feed that times out or errors is logged and skipped.
2. **Verify and dedupe**: candidates go to Gemini in one structured-JSON call that groups items covering the same incident and rejects product announcements, opinion pieces and unconfirmed single-source rumours. Articles already published in earlier runs are filtered out first.
3. **Analyse**: each verified group gets a second structured call (`response_schema`) returning the headline, severity, category, what/how/why, a Mermaid kill chain and an SVG memory-anchor. Mermaid is auto-quoted, SVG is sanitised (scripts, event handlers and external links removed), and both fall back to safe defaults if the model output is unusable.
4. **Publish**: new article pages are written, `incidents.json` is appended, `index.html` is rebuilt. Previous days' pages are never touched.
5. **Email**: runs *after* the commit/push and waits (up to 8 minutes) for the first article URL to return HTTP 200, so links are live when the email lands. With no new incidents, an "All Clear" email is sent (set `SEND_ALL_CLEAR=false` in the workflow env to disable) and the site is not rebuilt.

If every feed fails, or every Gemini analysis fails, the job exits with an error (red run) instead of reporting a false "All Clear".

## Setup guide

### 1. Create the repo and enable GitHub Pages
1. On GitHub: **New repository** (public, so Pages is free), e.g. `threat-intel-digest`.
2. Push this project to the `main` branch:
   ```bash
   git init && git add . && git commit -m "Initial commit"
   git branch -M main
   git remote add origin https://github.com/<you>/threat-intel-digest.git
   git push -u origin main
   ```
3. **Settings → Pages → Build and deployment**: Source = *Deploy from a branch*, Branch = `main`, Folder = `/docs`, then **Save**.
4. **Settings → Actions → General → Workflow permissions**: choose *Read and write permissions* and save (the workflow also declares `contents: write`).
5. Your site URL will be `https://<you>.github.io/<repo>`. That is your `SITE_BASE_URL` (no trailing slash).

### 2. Free Google AI Studio API key
1. Go to <https://aistudio.google.com/apikey> and sign in.
2. **Create API key** and copy it. This is `GEMINI_API_KEY`.
3. The code defaults to `gemini-3.8-flash` with fallback `gemini-4-hydrogen`, called through the Gemini Interactions API (it falls back to `generate_content` if your SDK lacks it). `GEMINI_THINKING_LEVEL` (default `high`) and `GEMINI_MAX_OUTPUT_TOKENS` are also configurable. If a model ID differs in your account, If either ID differs in your account, set the repo variables below or edit the two constants in `src/main.py`:
   - `GEMINI_MODEL`
   - `GEMINI_FALLBACK_MODEL`

   To use them, add `GEMINI_MODEL: ${{ vars.GEMINI_MODEL }}` under the *Build site* step's `env:` in the workflow and create matching **Repository variables**. An unavailable model is skipped automatically in favour of the fallback.

### 3. Gmail App Password
1. Enable 2-Step Verification on the Gmail account: <https://myaccount.google.com/security>.
2. Open <https://myaccount.google.com/apppasswords>, create an app password named e.g. "Threat Digest", and copy the 16-character code (spaces are stripped automatically). This is `GMAIL_APP_PASSWORD`.

### 4. Add the repository secrets
**Settings → Secrets and variables → Actions → New repository secret**, add all five:

| Secret | Value |
|---|---|
| `GEMINI_API_KEY` | key from AI Studio |
| `GMAIL_USER` | the Gmail address that sends the mail |
| `GMAIL_APP_PASSWORD` | the 16-character app password |
| `RECIPIENT_EMAIL` | where the digest is delivered (comma-separate for several) |
| `SITE_BASE_URL` | `https://<you>.github.io/<repo>` (no trailing slash) |

### 5. Manual test
1. **Actions** tab → **Daily Threat Digest** → **Run workflow** → branch `main` → **Run workflow**.
2. Watch the three steps: *Build site*, *Commit and push /docs*, *Send email digest*.
3. Check `docs/index.html` appears in the repo, open your Pages URL, and confirm the email arrived with working headline links.

The first Pages deployment can take a few minutes. If it is not live yet, the email step waits for it.

### Local dry run (optional)
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export GEMINI_API_KEY=...
python src/main.py build        # writes ./docs and ./.run/digest.json
python -m http.server -d docs   # preview at http://localhost:8000
```

## Tuning (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `LOOKBACK_HOURS` | 24 | ingestion window |
| `MAX_INCIDENTS` | 8 | max verified incidents analysed per night |
| `MAX_CANDIDATES` | 70 | max articles sent to the verification call |
| `REQUEST_PAUSE` | 6 | seconds between Gemini calls (free-tier rate limit) |
| `SEND_ALL_CLEAR` | true | send a brief email when nothing is found |

## Notes
- GitHub disables scheduled workflows after 60 days without repository activity. Nightly commits normally keep it alive; if a run is skipped for a long quiet stretch, re-enable it in the Actions tab.
- The AI output is a summary of public reporting. Each article links to the original sources for confirmation.
