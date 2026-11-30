# AI-SPM standalone (single HTML file)

`ai-spm-standalone.html` is the full AI-SPM app in one self-contained file. It has no server, no database and no external scripts, fonts or CDNs. Open it in any modern browser, by double-clicking it or from a static host.

## Sign in

The page opens already signed in as the demo user `ciso.synthetic`. Reloading the page signs that user back in whenever no one is signed in, so to try another account, log out and sign in without reloading.

Every synthetic account uses the password `Synthetic123!`:

| Username | Role |
| --- | --- |
| `ciso.synthetic` | CISO (all pages, including Threat Configuration and User Management) |
| `analyst.synthetic` | Security analyst |
| `engineer.synthetic` | AI/ML engineer (no Compliance page) |
| `compliance.synthetic` | Compliance officer |
| `inactive.synthetic` | Disabled account (login is refused) |

You can also use **Sign in with synthetic SSO** (OAuth, SAML or WebAuthn fixture), or create a new account.

## What runs in the browser

Each server feature is ported to client-side JavaScript:

| Feature | Port of |
| --- | --- |
| Synthetic fixtures (pipeline CSVs, bias set, poisoning, evasion, membership, attribute, Wiz, model card) | `scripts/seed-synthetic.ts` (same seeded RNG) |
| Prompt injection / jailbreak detector v2 (normalisation, EN/ES/FR/DE/PT rules, token highlights) | `server/analysis/prompt-detector.ts`, `synthetic-analysis.ts` |
| Practical Fast Math: six quality dimensions, KS drift, Isolation Forest, LOF | `server/analysis/fast-math.ts` |
| Resident agent (15-minute schedule while the tab is open, plus Run now) | `server/governance/resident-agent.ts` |
| GDPR / NIST governance reports with clause tables and the gap-coverage guard | `server/governance/report-synthesis.ts`, `gap-guard.ts` |
| Asset scan (model card findings and demographic parity), dataset quality and drift checks, Wiz fixture replay, NIST evidence check | `server/analysis/persist-results.ts`, `server/routes.ts` |
| Dashboard metrics, posture trend, compliance overview | `server/storage.ts` |
| Role-based access, matching the server's `requireRole` guards | `client/src/components/layout/sidebar.tsx`, `server/routes.ts` |

Governance reports come from a deterministic offline writer by default. To have a live model write them, add an OpenRouter API key under **Settings → OpenRouter**. The key is stored only in this browser and is sent only to `openrouter.ai`.

## Data

All state lives in the browser's `localStorage` under the key `ai-spm-standalone-v1`. **Settings → Data management** can export it as JSON, import it again, or reset it to the seeded fixtures.
