"""
SpeedBreaker — on-chain payout security gateway (prototype backend).

Request path (handoff spec, section 10):
  1. Submit        business request + original approval details
  2. Integrity     HMAC-SHA256 verify + field match (mandatory, cannot be overridden)
  3. Duplicate     replay check (backend pre-check; contract enforces atomically)
  4. Risk          behavioral checks + NetworkX graph (fail-closed on error)
  5. Supervisor    review queue for flagged items (cannot bypass mandatory checks)
  6. Contract      EIP-712 signatures + allowlist/cooldown/caps/approver count/
                   expiry/pause + signed risk attestation (chain.py mirrors the .sol)
  7. Simulator     simulated payout ONLY after live Authorized state
  8. Audit         SQLite off-chain + chain events

Run:  uvicorn backend.main:app --reload   (from project root)
"""
import itertools
import os
from typing import List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from backend import config as cfg
from backend import store
from backend.chain import SpeedBreakerChain
from backend.crypto_utils import (
    beneficiary_hash,
    hmac_sign,
    hmac_verify,
    purpose_hash,
    sign_approval,
    sign_risk_attestation,
    verify_approval,
    verify_risk_attestation,
)
from backend.risk_engine import analyze as risk_analyze

app = FastAPI(title="SpeedBreaker On-chain Payout Security Gateway (Prototype)")
chain = SpeedBreakerChain(cfg)
TXS = {}  # txId -> full record (off-chain detail; only hashes go on-chain)
_tx_counter = itertools.count(1)
_nonce_counter = itertools.count(1)

store.init_db()


# ------------------------------------------------------------------ seed ---
def seed():
    now = chain.now()
    chain.add_beneficiary(beneficiary_hash("BEN-DEMO-27"),
                          "BEN-DEMO-27 (established vendor)", added_at=now - 30 * 86400)
    chain.add_beneficiary(beneficiary_hash("BEN-DEMO-88"),
                          "BEN-DEMO-88 (graph-flagged)", added_at=now - 30 * 86400)
    chain.add_beneficiary(beneficiary_hash("BEN-DEMO-NEW"),
                          "BEN-DEMO-NEW (just added)", added_at=now)
    # BEN-DEMO-99 is intentionally NOT allowlisted (allowlist rejection demo).


seed()


# ---------------------------------------------------------------- models ---
class PipelineRequest(BaseModel):
    amount: int
    beneficiaryId: str
    purpose: str = "Vendor payment (demo)"
    approvers: List[str] = [cfg.APPROVER_A]
    tamper: bool = False                 # simulate post-approval modification
    approvalAmount: Optional[int] = None  # approved amount if different from request
    approvalBeneficiaryId: Optional[str] = None
    validUntilOffset: Optional[int] = None  # seconds from now (default: config)
    nonce: Optional[int] = None
    txId: Optional[str] = None


class ReviewRequest(BaseModel):
    decision: str  # "approve" | "decline"
    note: str = ""


class AddBeneficiaryRequest(BaseModel):
    beneficiaryId: str


class TimeTravelRequest(BaseModel):
    seconds: int


# -------------------------------------------------------------- pipeline ---
def _step(steps, name, outcome, reason, details=None):
    steps.append({"step": name, "outcome": outcome, "reason": reason, "details": details})
    store.log_event(steps_tx_id[0], name, outcome, reason, details)


steps_tx_id = [""]  # tiny helper so _step can audit with the current tx id


def run_pipeline(req: PipelineRequest, supervisor_approved: bool = False) -> dict:
    steps = []
    tx_id = req.txId or f"TX-2026-{next(_tx_counter):04d}"
    steps_tx_id[0] = tx_id
    nonce = req.nonce if req.nonce is not None else next(_nonce_counter)
    valid_until = chain.now() + (req.validUntilOffset
                                 if req.validUntilOffset is not None else cfg.AUTH_EXPIRY_SECONDS)
    ben_hash = beneficiary_hash(req.beneficiaryId)
    pur_hash = purpose_hash(req.purpose)

    # The business approval (what was originally approved + its HMAC).
    approved = {
        "transactionId": tx_id,
        "amount": req.approvalAmount if req.approvalAmount is not None else req.amount,
        "beneficiaryId": req.approvalBeneficiaryId or req.beneficiaryId,
        "purpose": req.purpose,
        "nonce": nonce,
    }
    approval_hmac = hmac_sign(approved, cfg.HMAC_SECRET)

    # The payout request as submitted (tamper = modified after approval).
    request_fields = {
        "transactionId": tx_id,
        "amount": req.amount,
        "beneficiaryId": req.beneficiaryId,
        "purpose": req.purpose,
        "nonce": nonce,
    }
    if req.tamper:
        request_fields["amount"] = req.amount * 10  # attacker inflates the amount

    rec = TXS.setdefault(tx_id, {})
    rec.update({
        "txId": tx_id, "amount": request_fields["amount"],
        "beneficiaryId": request_fields["beneficiaryId"], "purpose": req.purpose,
        "beneficiaryHash": ben_hash, "purposeHash": pur_hash,
        "nonce": nonce, "validUntil": valid_until,
        "approvalHmac": approval_hmac, "status": "Pending",
        "approvers": list(req.approvers), "supervisorApproved": supervisor_approved,
    })

    def finish(status, reason):
        rec["status"] = status
        rec["reason"] = reason
        store.log_event(tx_id, "Final outcome", status, reason)
        return {"txId": tx_id, "status": status, "reason": reason,
                "steps": steps, "record": rec}

    # ---- Step 2: integrity (HMAC + field match) — mandatory, no override ----
    integrity_ok = hmac_verify(request_fields, approval_hmac, cfg.HMAC_SECRET) \
        and request_fields == approved
    if integrity_ok:
        _step(steps, "2. Integrity (HMAC-SHA256)", "PASS",
              "Request matches approved amount/beneficiary/purpose")
    else:
        _step(steps, "2. Integrity (HMAC-SHA256)", "REJECT",
              "Approval mismatch: request differs from approved details")
        return finish("Rejected", "Approval mismatch (HMAC integrity check failed)")

    # ---- Step 3: duplicate / replay pre-check ----
    if nonce in chain.consumed_nonces:
        _step(steps, "3. Duplicate check", "REJECT", "Nonce already consumed (replay)")
        return finish("Rejected", "Replay: nonce already consumed")
    _step(steps, "3. Duplicate check", "PASS", "Nonce not previously consumed")

    # ---- Step 4: risk analysis (behavioral + NetworkX graph) ----
    is_new = req.beneficiaryId == "BEN-DEMO-NEW"
    try:
        risk = risk_analyze(req.amount, req.beneficiaryId, req.purpose,
                            is_new_beneficiary=is_new)
        rec["risk"] = {"score": risk.score, "decision": risk.decision,
                       "reasons": risk.reasons, "graph": risk.graph_info}
        if risk.decision == "PASS":
            _step(steps, "4. Risk analysis", "PASS",
                  f"Score {risk.score}/100 — no flags", rec["risk"])
        else:
            _step(steps, "4. Risk analysis", "HOLD",
                  f"Score {risk.score}/100 — {'; '.join(risk.reasons)}", rec["risk"])
    except Exception as exc:  # fail-closed: risk-service failure pauses the payout
        _step(steps, "4. Risk analysis", "HOLD",
              f"Risk service unavailable ({exc}) — payout held for safety")
        return finish("Held", "Risk service failure — payout held (fail-closed)")

    # ---- Step 5: supervisor review (only for flagged items) ----
    if rec["risk"]["decision"] in ("HOLD", "FAIL") and not supervisor_approved:
        _step(steps, "5. Supervisor review", "HOLD",
              "Flagged item queued for supervisor review")
        return finish("Held", "Awaiting supervisor review")

    # ---- Step 6a: EIP-712 approver signatures ----
    recovered = []
    sig_details = []
    for addr in req.approvers:
        wallet = cfg.WALLETS.get(addr)
        if not wallet:
            _step(steps, "6. Approver signatures", "REJECT", f"Unknown approver {addr}")
            return finish("Rejected", f"Unknown approver {addr}")
        sig = sign_approval(tx_id, request_fields["amount"], ben_hash, pur_hash,
                            nonce, valid_until, wallet["private_key"])
        signer = verify_approval(tx_id, request_fields["amount"], ben_hash, pur_hash,
                                 nonce, valid_until, sig)
        recovered.append(signer)
        sig_details.append({"approver": wallet["name"], "address": signer,
                            "signature": sig[:18] + "..."})
    _step(steps, "6. Approver signatures", "PASS",
          f"{len(recovered)} signature(s) verified", sig_details)
    rec["signatures"] = sig_details

    # ---- Step 6b: signed risk attestation (backend signer -> contract) ----
    att_ts = chain.now()
    att_valid_until = att_ts + cfg.RISK_ATTESTATION_TTL
    att_decision = "PASS" if (rec["risk"]["decision"] == "PASS" or supervisor_approved) else "HOLD"
    att_sig = sign_risk_attestation(tx_id, rec["risk"]["score"], att_decision,
                                    att_ts, att_valid_until, cfg.RISK_POLICY_VERSION,
                                    cfg.WALLETS[cfg.RISK_SIGNER]["private_key"])
    att_signer = verify_risk_attestation(tx_id, rec["risk"]["score"], att_decision,
                                         att_ts, att_valid_until, cfg.RISK_POLICY_VERSION, att_sig)
    risk_signer_valid = att_signer.lower() == cfg.RISK_SIGNER.lower()
    attestation = {"decision": att_decision, "validUntil": att_valid_until,
                   "score": rec["risk"]["score"]}
    _step(steps, "6. Risk attestation", "PASS" if risk_signer_valid else "REJECT",
          f"Signed by {att_signer[:10]}... decision={att_decision}", attestation)

    # ---- Step 6c: contract gate (chain.py mirrors the Solidity contract) ----
    status, reason = chain.authorize(
        tx_id, request_fields["amount"], ben_hash, nonce, valid_until,
        recovered, attestation, risk_signer_valid)
    outcome = {"Authorized": "PASS", "Held": "HOLD", "Rejected": "REJECT"}[status]
    _step(steps, "6. Contract rules", outcome, reason)
    if status != "Authorized":
        return finish(status, reason)

    # ---- Step 7: simulated payout gateway (checks LIVE authorized state) ----
    live = chain.txs.get(tx_id, {}).get("status")
    if live != "Authorized":
        _step(steps, "7. Simulated payout", "REJECT",
              f"Gateway blocked: live contract state is {live}")
        return finish("Rejected", "Gateway blocked: not currently authorized")
    chain.txs[tx_id]["status"] = "Completed"
    chain.emit("PayoutCompleted", tx_id, {"simulated": True})
    _step(steps, "7. Simulated payout", "PASS",
          "Demo payout released (simulated — no real funds moved)")
    return finish("Completed", "Authorized and simulated payout completed")


# ------------------------------------------------------------- scenarios ---
def reset_all():
    chain.reset()
    TXS.clear()
    store.clear_audit()
    seed()
    return {"ok": True}


SCENARIOS = {}


def scenario(name):
    def deco(fn):
        SCENARIOS[name] = fn
        return fn
    return deco


@scenario("happy_path")
def _happy():
    reset_all()
    return run_pipeline(PipelineRequest(amount=50000, beneficiaryId="BEN-DEMO-27",
                                        approvers=[cfg.APPROVER_A]))


@scenario("tamper_mismatch")
def _tamper():
    reset_all()
    # Approved: INR 50,000 to BEN-DEMO-27. Request tampered to 5,00,000 / BEN-DEMO-88.
    return run_pipeline(PipelineRequest(amount=500000, beneficiaryId="BEN-DEMO-88",
                                        approvalAmount=50000,
                                        approvalBeneficiaryId="BEN-DEMO-27",
                                        approvers=[cfg.APPROVER_A]))


@scenario("replay")
def _replay():
    reset_all()
    first = run_pipeline(PipelineRequest(amount=50000, beneficiaryId="BEN-DEMO-27",
                                         approvers=[cfg.APPROVER_A], nonce=424242))
    second = run_pipeline(PipelineRequest(amount=50000, beneficiaryId="BEN-DEMO-27",
                                          approvers=[cfg.APPROVER_A], nonce=424242))
    return {"first": first, "second": second}


@scenario("two_approver")
def _two():
    reset_all()
    one = run_pipeline(PipelineRequest(amount=250000, beneficiaryId="BEN-DEMO-27",
                                       approvers=[cfg.APPROVER_A]))
    two = run_pipeline(PipelineRequest(amount=250000, beneficiaryId="BEN-DEMO-27",
                                       approvers=[cfg.APPROVER_A, cfg.APPROVER_B]))
    return {"afterOneApprover": one, "afterTwoApprovers": two}


@scenario("cooldown")
def _cooldown():
    reset_all()
    blocked = run_pipeline(PipelineRequest(amount=10000, beneficiaryId="BEN-DEMO-NEW",
                                           approvers=[cfg.APPROVER_A]))
    chain.time_offset += 25 * 3600  # demo time-travel past the 24h cooldown
    eligible = run_pipeline(PipelineRequest(amount=10000, beneficiaryId="BEN-DEMO-NEW",
                                            approvers=[cfg.APPROVER_A]))
    return {"duringCooldown": blocked, "afterCooldown": eligible}


@scenario("caps")
def _caps():
    reset_all()
    over_tx = run_pipeline(PipelineRequest(amount=600000, beneficiaryId="BEN-DEMO-27",
                                           approvers=[cfg.APPROVER_A, cfg.APPROVER_B]))
    ok1 = run_pipeline(PipelineRequest(amount=400000, beneficiaryId="BEN-DEMO-27",
                                       approvers=[cfg.APPROVER_A, cfg.APPROVER_B]))
    ok2 = run_pipeline(PipelineRequest(amount=400000, beneficiaryId="BEN-DEMO-27",
                                       approvers=[cfg.APPROVER_A, cfg.APPROVER_B]))
    over_daily = run_pipeline(PipelineRequest(amount=300000, beneficiaryId="BEN-DEMO-27",
                                              approvers=[cfg.APPROVER_A, cfg.APPROVER_B]))
    return {"overPerTxCap": over_tx, "first400k": ok1, "second400k": ok2,
            "overDailyBudget": over_daily}


@scenario("pause")
def _pause():
    reset_all()
    chain.set_paused(True, cfg.PAUSER)
    blocked = run_pipeline(PipelineRequest(amount=50000, beneficiaryId="BEN-DEMO-27",
                                           approvers=[cfg.APPROVER_A]))
    chain.set_paused(False, cfg.PAUSER)
    ok = run_pipeline(PipelineRequest(amount=50000, beneficiaryId="BEN-DEMO-27",
                                      approvers=[cfg.APPROVER_A]))
    return {"whilePaused": blocked, "afterUnpause": ok}


@scenario("expiry")
def _expiry():
    reset_all()
    expired = run_pipeline(PipelineRequest(amount=50000, beneficiaryId="BEN-DEMO-27",
                                           approvers=[cfg.APPROVER_A],
                                           validUntilOffset=-60))  # already expired
    return {"expiredSignature": expired}


@scenario("risk_hold")
def _risk():
    reset_all()
    held = run_pipeline(PipelineRequest(amount=75000, beneficiaryId="BEN-DEMO-88",
                                        approvers=[cfg.APPROVER_A]))
    return {"heldForReview": held}


# ------------------------------------------------------------------- API ---
@app.get("/api/health")
def health():
    return {"status": "ok", "service": "SpeedBreaker prototype"}


@app.get("/api/config")
def get_config():
    return {
        "twoApproverThreshold": cfg.TWO_APPROVER_THRESHOLD,
        "perTxCap": cfg.PER_TX_CAP,
        "dailyCap": cfg.DAILY_CAP,
        "cooldownSeconds": cfg.COOLDOWN_SECONDS,
        "authExpirySeconds": cfg.AUTH_EXPIRY_SECONDS,
        "riskAttestationTtl": cfg.RISK_ATTESTATION_TTL,
        "chainId": cfg.CHAIN_ID,
        "contractAddress": cfg.CONTRACT_ADDRESS,
        "wallets": [{"address": a, "name": w["name"], "role": w["role"]}
                    for a, w in cfg.WALLETS.items()],
    }


@app.post("/api/pipeline/run")
def pipeline_run(req: PipelineRequest):
    return run_pipeline(req)


@app.get("/api/requests")
def list_requests():
    return list(TXS.values())


@app.post("/api/requests/{tx_id}/review")
def review(tx_id: str, body: ReviewRequest):
    rec = TXS.get(tx_id)
    if not rec:
        raise HTTPException(404, "Unknown transaction")
    if rec["status"] != "Held":
        raise HTTPException(400, "Transaction is not held")
    if body.decision == "decline":
        rec["status"] = "Rejected"
        rec["reason"] = f"Supervisor declined: {body.note}"
        store.log_event(tx_id, "5. Supervisor review", "REJECT", rec["reason"])
        return {"txId": tx_id, "status": "Rejected", "reason": rec["reason"]}
    # approve -> resume pipeline with supervisor approval
    req = PipelineRequest(amount=rec["amount"], beneficiaryId=rec["beneficiaryId"],
                          purpose=rec["purpose"], approvers=rec["approvers"],
                          nonce=rec["nonce"], txId=tx_id,
                          validUntilOffset=rec["validUntil"] - chain.now())
    return run_pipeline(req, supervisor_approved=True)


@app.post("/api/admin/pause")
def pause():
    chain.set_paused(True, cfg.PAUSER)
    store.log_event(None, "Admin", "PAUSED", "Emergency pause activated")
    return {"paused": True}


@app.post("/api/admin/unpause")
def unpause():
    chain.set_paused(False, cfg.PAUSER)
    store.log_event(None, "Admin", "UNPAUSED", "Emergency pause lifted")
    return {"paused": False}


@app.post("/api/admin/beneficiaries")
def add_beneficiary(body: AddBeneficiaryRequest):
    chain.add_beneficiary(beneficiary_hash(body.beneficiaryId), body.beneficiaryId)
    return {"ok": True, "beneficiaryId": body.beneficiaryId}


@app.post("/api/demo/time-travel")
def time_travel(body: TimeTravelRequest):
    chain.time_offset += body.seconds
    return {"demoTimeOffsetSeconds": chain.time_offset}


@app.post("/api/demo/reset")
def reset():
    return reset_all()


@app.post("/api/demo/scenarios/{name}")
def run_scenario(name: str):
    if name not in SCENARIOS:
        raise HTTPException(404, f"Unknown scenario {name}")
    return SCENARIOS[name]()


@app.get("/api/state")
def state():
    return chain.get_state()


@app.get("/api/audit")
def audit():
    return store.get_audit()


# --------------------------------------------------------------- frontend --
FRONTEND = os.path.join(os.path.dirname(__file__), "..", "frontend", "index.html")


@app.get("/")
def index():
    return FileResponse(FRONTEND, media_type="text/html")
