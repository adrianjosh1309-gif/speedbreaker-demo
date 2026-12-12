"""
SpeedBreaker prototype configuration.

All thresholds are explicit, documented demo defaults (see README -> Configuration).
Amounts are integer INR rupees (1 unit = INR 1) for demo readability.
In production, use integer minor units (paise) and document the mapping.

Security boundary (from the handoff spec):
  - HMAC secret, raw beneficiary details, risk features, supervisor notes stay OFF-CHAIN.
  - On-chain: hashes, nonce, expiry, limits, allowlist, pause flag, signer, events.
"""
import os

try:
    from dotenv import load_dotenv

    load_dotenv()
except Exception:
    pass

# --- HMAC (off-chain only; never send to browser or chain) ---
HMAC_SECRET = os.environ.get("SPEEDBREAKER_HMAC_SECRET", "demo-hmac-secret-change-me")

# --- Chain identity (Hardhat local chain defaults) ---
CHAIN_ID = int(os.environ.get("SPEEDBREAKER_CHAIN_ID", "31337"))
CONTRACT_ADDRESS = os.environ.get(
    "SPEEDBREAKER_CONTRACT_ADDRESS",
    "0x5FbDB2315678afecb367f032d93F642f64180aa3",  # first Hardhat deployment address
)
DOMAIN_NAME = "SpeedBreakerGateway"
DOMAIN_VERSION = "1"

# --- Five on-chain controls (configurable demo defaults) ---
TWO_APPROVER_THRESHOLD = int(os.environ.get("SPEEDBREAKER_TWO_APPROVER_THRESHOLD", "100000"))
PER_TX_CAP = int(os.environ.get("SPEEDBREAKER_PER_TX_CAP", "500000"))
DAILY_CAP = int(os.environ.get("SPEEDBREAKER_DAILY_CAP", "1000000"))
COOLDOWN_SECONDS = int(os.environ.get("SPEEDBREAKER_COOLDOWN_SECONDS", "86400"))
AUTH_EXPIRY_SECONDS = int(os.environ.get("SPEEDBREAKER_AUTH_EXPIRY_SECONDS", "900"))
RISK_ATTESTATION_TTL = int(os.environ.get("SPEEDBREAKER_RISK_ATTESTATION_TTL", "300"))
RISK_POLICY_VERSION = "risk-policy-v1"

# --- Demo wallets: derived deterministically from public seeds
#     (private_key = keccak256("speedbreaker-demo-<role>"), address derived
#     from the key so the pair can never mismatch).
#     Demo only — NEVER use these keys in production. ---
from eth_account import Account as _Account
from eth_utils import keccak as _keccak


def _demo_key(seed: str) -> str:
    return "0x" + _keccak(seed.encode()).hex()


def _wallet(seed: str, name: str, role: str) -> dict:
    key = _demo_key(seed)
    return {"name": name, "role": role, "private_key": key,
            "address": _Account.from_key(key).address}


WALLETS = {}
for _seed, _name, _role in [
    ("speedbreaker-demo-approver-a", "Approver A (Aarav)", "approver"),
    ("speedbreaker-demo-approver-b", "Approver B (Bhavna)", "approver"),
    ("speedbreaker-demo-supervisor", "Supervisor (Suresh)", "supervisor"),
    ("speedbreaker-demo-pauser", "Pauser (Pooja)", "pauser"),
    ("speedbreaker-demo-risk-signer", "Risk Signer (backend)", "risk_signer"),
]:
    _w = _wallet(_seed, _name, _role)
    WALLETS[_w["address"]] = _w

APPROVER_A = _wallet("speedbreaker-demo-approver-a", "", "")["address"]
APPROVER_B = _wallet("speedbreaker-demo-approver-b", "", "")["address"]
SUPERVISOR = _wallet("speedbreaker-demo-supervisor", "", "")["address"]
PAUSER = _wallet("speedbreaker-demo-pauser", "", "")["address"]
RISK_SIGNER = _wallet("speedbreaker-demo-risk-signer", "", "")["address"]

APPROVERS = [APPROVER_A, APPROVER_B]
