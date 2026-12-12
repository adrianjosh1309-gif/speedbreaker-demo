# SpeedBreaker — On-chain Payout Security Gateway (Prototype)

A pre-payment security checkpoint: **no payout is released unless the request matches its approval, passes risk checks, satisfies contract rules, and carries a valid authorization.** Built from the *SpeedBreaker On-chain Prototype Handoff* spec. Synthetic demo data only — no real funds ever move.

```
Business UI ──► Backend ──► Risk + Review ──► Contract gate ──► Simulator
                HMAC, match,   NetworkX graph,   EIP-712 + rules   Release only
                replay check   supervisor queue  + state update    if Authorized
```

## Publish a live GitHub Pages demo

GitHub Pages can host the **static browser demo** only; it cannot run the Python API or SQLite backend. The static demo is a browser-side prototype, not a production security service. Its demo HMAC secret and signing keys are public by design; never use this page to approve real payouts or put real credentials/data in it. The Python backend and Solidity contract remain in the repository for local/test-chain use.

1. Create a GitHub repository and upload/push this project.
2. In the repository, open **Settings → Pages**.
3. Under **Build and deployment**, choose **Deploy from a branch**.
4. Choose branch **main**, folder **/docs**, then click **Save**.
5. Wait for deployment. Your shareable page is `https://<your-username>.github.io/<repository-name>/`.

The published demo entry point is `docs/index.html`; it uses ethers.js 6 from jsDelivr and requires an internet connection. The source/API project can still be run locally with the steps below. For a live Python-backed service, use a Python-capable host rather than GitHub Pages.

## Quick start (VS Code)

**Option A — dashboard (recommended)**
```bash
cd speedbreaker-demo
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn backend.main:app --reload
```
Open **http://127.0.0.1:8000** → click any scenario button (1–9) or run a custom request.

**Option B — terminal demo (no server)**
```bash
python scripts/run_demo.py
```

**Option C — automated acceptance tests**
```bash
python scripts/test_scenarios.py     # 12/12 must pass
```

VS Code: open this folder, press **F5** → choose *SpeedBreaker API (uvicorn)*, *Run demo scenarios (CLI)*, or *Run acceptance tests* (see `.vscode/launch.json`).

## What each scenario proves

| # | Scenario | Expected outcome |
|---|----------|------------------|
| 1 | Valid low-risk payment (INR 50,000 → BEN-DEMO-27) | **Completed** — Authorized + simulated payout |
| 2 | Tampered request (approved 50,000/27 → submitted 5,00,000/88) | **Rejected** — HMAC approval mismatch |
| 3 | Replay (same nonce twice) | 1st Completed, 2nd **Rejected** — nonce consumed |
| 4 | Two-person rule (INR 2,50,000) | 1 approver → **Held**; 2nd distinct approver → **Completed** |
| 5 | New-beneficiary cooldown (BEN-DEMO-NEW) | **Held** during 24h cooldown → **Completed** after time-travel |
| 6 | Caps | INR 6,00,000 → **Rejected** (per-tx cap); 4,00,000×2 OK; next 3,00,000 → **Rejected** (daily budget) |
| 7 | Emergency pause | Valid payout **Rejected** while paused → **Completed** after unpause |
| 8 | Expired signature (`validUntil` in past) | **Rejected** — authorization expired |
| 9 | Risk/graph alert (BEN-DEMO-88, 1 hop from fraud node) | **Held** → supervisor queue → approve → **Completed** |

Decision vocabulary: **PASS/Authorized** (gateway may proceed) · **HOLD** (needs attention, no payout) · **REJECT** (mandatory rule failed, no payout). A supervisor can decide a risk hold but **cannot override** integrity, replay, allowlist, cap, expiry, or pause failures.

## Project layout

```
speedbreaker-demo/
├── backend/
│   ├── main.py          FastAPI app + 8-step pipeline orchestrator + API
│   ├── config.py        All thresholds/wallets (explicit demo defaults)
│   ├── crypto_utils.py  HMAC-SHA256 integrity + EIP-712 sign/verify
│   ├── risk_engine.py   Behavioral checks + NetworkX beneficiary graph
│   ├── chain.py         Python mirror of the Solidity contract (same rules)
│   └── store.py         SQLite off-chain audit log
├── docs/index.html      GitHub Pages browser-only demo (no build step)
├── frontend/index.html  Python-backed local dashboard
├── contracts/
│   ├── SpeedBreakerGateway.sol   Real EVM contract (self-contained EIP-712)
│   ├── hardhat.config.js, package.json
│   ├── scripts/deploy.js         Deploy to local Hardhat chain
│   └── test/SpeedBreakerGateway.js  On-chain tests (7 cases)
├── scripts/
│   ├── run_demo.py        Terminal walkthrough of all scenarios
│   └── test_scenarios.py  12 acceptance tests
└── .vscode/               F5 debug configs
```

## Why a Python "chain simulator"?

The demo must run with **zero blockchain infrastructure** (no node, no MetaMask). `backend/chain.py` enforces the *same rules, in the same order, with the same outcomes* as `contracts/SpeedBreakerGateway.sol`, using **real EIP-712 cryptography** (`eth_account`) for signatures. Deploy the `.sol` with Hardhat when you want the real on-chain version:

```bash
cd contracts
npm install
npx hardhat test        # 7 on-chain tests
npx hardhat run scripts/deploy.js   # deploy to local chain
```
Then set `SPEEDBREAKER_CONTRACT_ADDRESS` in `.env` to the deployed address.

## Configuration (explicit demo defaults)

Amounts are integer **INR rupees** (1 unit = INR 1) for readability; production should use minor units (paise). Override via `.env` (see `.env.example`).

| Setting | Default | Meaning |
|---|---|---|
| `SPEEDBREAKER_TWO_APPROVER_THRESHOLD` | 100,000 | ≥ this needs 2 distinct approvers |
| `SPEEDBREAKER_PER_TX_CAP` | 500,000 | max per transaction |
| `SPEEDBREAKER_DAILY_CAP` | 1,000,000 | max per UTC calendar day |
| `SPEEDBREAKER_COOLDOWN_SECONDS` | 86,400 (24h) | wait for newly added beneficiaries |
| `SPEEDBREAKER_AUTH_EXPIRY_SECONDS` | 900 (15 min) | EIP-712 approval lifetime |
| `SPEEDBREAKER_RISK_ATTESTATION_TTL` | 300 (5 min) | signed risk result lifetime |
| `SPEEDBREAKER_CHAIN_ID` | 31337 | Hardhat local chain |
| `SPEEDBREAKER_HMAC_SECRET` | demo value | **backend only — never send to browser/chain** |

Demo wallets are derived deterministically (`keccak256("speedbreaker-demo-<role>")`) — see `backend/config.py`. **Demo keys only; never use in production.**

## Data boundary (what goes where)

- **On-chain:** beneficiary/purpose hashes, nonce, expiry, limits, allowlist + added-time, pause flag, risk-signer address, state + events.
- **Off-chain:** full payout details, HMAC secret + verification, risk features/graph, supervisor notes, UI, SQLite audit, simulated payout execution.
- Solidity cannot call Python/NetworkX — the backend submits a **signed risk attestation** that the contract verifies.

## API reference

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/` | Dashboard |
| `GET` | `/api/health`, `/api/config`, `/api/state`, `/api/audit`, `/api/requests` | Status, config, chain state, audit, requests |
| `POST` | `/api/pipeline/run` | Run the full 8-step pipeline for a request |
| `POST` | `/api/requests/{txId}/review` | Supervisor approve/decline a held item |
| `POST` | `/api/admin/pause` · `/api/admin/unpause` | Emergency circuit breaker |
| `POST` | `/api/admin/beneficiaries` | Add to allowlist (starts cooldown) |
| `POST` | `/api/demo/scenarios/{name}` | Run a canned scenario (see table) |
| `POST` | `/api/demo/time-travel` · `/api/demo/reset` | Advance demo clock · reset state |

## Security notes

- The simulated payout gateway **re-checks live contract state** before releasing — a stale "Authorized" cannot release funds.
- Nonce consumption + daily-spend update happen **atomically** with authorization (no race past the rules).
- Risk-service failure is **fail-closed** (payout held, never silently approved).
- No real payment rails, production credentials, or customer data are included.
