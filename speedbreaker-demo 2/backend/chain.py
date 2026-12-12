"""
Python mirror of contracts/SpeedBreakerGateway.sol.

Why this exists: the demo must run with zero blockchain infrastructure
(no node, no MetaMask). This simulator enforces the SAME rules, in the SAME
order, with the SAME outcomes as the Solidity contract, so every scenario
behaves identically on the local chain. Deploy the .sol with Hardhat when
you want the real on-chain version (see contracts/).

Check order in authorize() (mirrors the contract):
  1. emergency pause        -> Rejected
  2. replay (nonce used)    -> Rejected
  3. signature expiry       -> Rejected
  4. beneficiary allowlist  -> Rejected
  5. new-beneficiary cooldown -> Held
  6. per-transaction cap    -> Rejected
  7. daily budget (UTC day) -> Rejected
  8. required approver count -> Held
  9. risk attestation       -> Held/Rejected
 10. all pass -> Authorized (nonce consumed + daily spend updated atomically)
"""
import time
from datetime import datetime, timezone


class SpeedBreakerChain:
    def __init__(self, cfg):
        self.cfg = cfg
        self.paused = False
        self.consumed_nonces = set()
        self.daily_spend = {}   # UTC date string -> int
        self.allowlist = {}     # beneficiaryHash -> {label, added_at, active}
        self.txs = {}           # txId -> {status, reason, amount, ...}
        self.events = []        # chain events (audit anchor)
        self.time_offset = 0    # demo time-travel (seconds)

    # ------------------------------------------------------------ clock ----
    def now(self) -> int:
        return int(time.time()) + self.time_offset

    def _day_key(self, ts=None) -> str:
        ts = ts if ts is not None else self.now()
        return datetime.fromtimestamp(ts, tz=timezone.utc).date().isoformat()

    # ------------------------------------------------------------ events ---
    def emit(self, event_type, tx_id, details):
        event = {"type": event_type, "txId": tx_id, "timestamp": self.now(), "details": details}
        self.events.append(event)
        return event

    # ---------------------------------------------------------- allowlist --
    def add_beneficiary(self, beneficiary_hash, label, added_at=None):
        self.allowlist[beneficiary_hash] = {
            "label": label,
            "added_at": added_at if added_at is not None else self.now(),
            "active": True,
        }
        self.emit("BeneficiaryAdded", None, {"beneficiaryHash": beneficiary_hash, "label": label})

    def cooldown_remaining(self, beneficiary_hash) -> int:
        entry = self.allowlist.get(beneficiary_hash)
        if not entry:
            return -1
        return max(0, self.cfg.COOLDOWN_SECONDS - (self.now() - entry["added_at"]))

    # ------------------------------------------------------------- pause ---
    def set_paused(self, paused: bool, actor: str):
        self.paused = paused
        self.emit("Paused" if paused else "Unpaused", None, {"actor": actor})

    # --------------------------------------------------------- authorize ---
    def _set(self, tx_id, status, reason, extra=None):
        rec = self.txs.setdefault(tx_id, {})
        rec["status"] = status
        rec["reason"] = reason
        if extra:
            rec.update(extra)
        self.emit(status, tx_id, {"reason": reason, **(extra or {})})
        return status, reason

    def authorize(self, tx_id, amount, beneficiary_hash, nonce, valid_until,
                  approvers, risk_attestation, risk_signer_valid):
        """approvers: list of recovered signer addresses (valid signatures only).
        risk_attestation: {decision, validUntil, score}."""
        # 1. Emergency circuit breaker
        if self.paused:
            return self._set(tx_id, "Rejected", "Emergency pause active — no new authorizations")

        # 2. Replay protection
        if nonce in self.consumed_nonces:
            return self._set(tx_id, "Rejected", "Replay: nonce already consumed")

        # 3. Time-bound authorization (expiry inside signed payload)
        if self.now() > valid_until:
            return self._set(tx_id, "Rejected", "Authorization expired (validUntil passed)")

        # 4. Beneficiary allowlist
        entry = self.allowlist.get(beneficiary_hash)
        if not entry or not entry["active"]:
            return self._set(tx_id, "Rejected", "Beneficiary not allowlisted")

        # 5. New-beneficiary cooldown
        remaining = self.cooldown_remaining(beneficiary_hash)
        if remaining > 0:
            mins = remaining // 60
            return self._set(tx_id, "Held",
                             f"Beneficiary cooldown active ({mins} min remaining)")

        # 6. Per-transaction cap
        if amount > self.cfg.PER_TX_CAP:
            return self._set(tx_id, "Rejected",
                             f"Exceeds per-transaction cap (INR {self.cfg.PER_TX_CAP:,})")

        # 7. Daily budget (UTC calendar day)
        day = self._day_key()
        spent = self.daily_spend.get(day, 0)
        if spent + amount > self.cfg.DAILY_CAP:
            return self._set(tx_id, "Rejected",
                             f"Exceeds daily budget (spent INR {spent:,}, cap INR {self.cfg.DAILY_CAP:,})")

        # 8. Two-person approval above threshold (distinct approvers)
        required = 2 if amount >= self.cfg.TWO_APPROVER_THRESHOLD else 1
        distinct = {a.lower() for a in approvers}
        if len(distinct) < required:
            return self._set(tx_id, "Held",
                             f"Requires {required} distinct approver(s) (have {len(distinct)})")

        # 9. Signed risk attestation
        if not risk_signer_valid:
            return self._set(tx_id, "Rejected", "Invalid risk attestation signature")
        if risk_attestation["decision"] != "PASS":
            return self._set(tx_id, "Held",
                             f"Risk attestation decision is {risk_attestation['decision']}, not PASS")
        if self.now() > risk_attestation["validUntil"]:
            return self._set(tx_id, "Rejected", "Risk attestation expired")

        # 10. All checks passed -> Authorized. Consume nonce + update daily
        #     spend in the same atomic step (no race past the rules).
        self.consumed_nonces.add(nonce)
        self.daily_spend[day] = spent + amount
        return self._set(tx_id, "Authorized", "All checks passed",
                         {"amount": amount, "dailySpent": self.daily_spend[day]})

    # -------------------------------------------------------------- state --
    def get_state(self):
        day = self._day_key()
        return {
            "paused": self.paused,
            "chainId": self.cfg.CHAIN_ID,
            "contractAddress": self.cfg.CONTRACT_ADDRESS,
            "dailySpent": self.daily_spend.get(day, 0),
            "dailyCap": self.cfg.DAILY_CAP,
            "perTxCap": self.cfg.PER_TX_CAP,
            "twoApproverThreshold": self.cfg.TWO_APPROVER_THRESHOLD,
            "cooldownSeconds": self.cfg.COOLDOWN_SECONDS,
            "consumedNonces": sorted(self.consumed_nonces),
            "allowlist": [
                {
                    "beneficiaryHash": h,
                    "label": v["label"],
                    "addedAt": v["added_at"],
                    "active": v["active"],
                    "cooldownRemainingSeconds": self.cooldown_remaining(h),
                }
                for h, v in self.allowlist.items()
            ],
            "txs": self.txs,
            "events": self.events,
            "demoTimeOffsetSeconds": self.time_offset,
            "now": self.now(),
        }

    def reset(self):
        self.paused = False
        self.consumed_nonces = set()
        self.daily_spend = {}
        self.allowlist = {}
        self.txs = {}
        self.events = []
        self.time_offset = 0
