"""
Acceptance tests for every must-show scenario in the handoff spec (section 12).

Run:  python scripts/test_scenarios.py      (or: pytest scripts/test_scenarios.py)
"""
import sys

sys.path.insert(0, ".")

from fastapi.testclient import TestClient  # noqa: E402

from backend.main import app  # noqa: E402

client = TestClient(app)


def test_happy_path():
    r = client.post("/api/demo/scenarios/happy_path").json()
    assert r["status"] == "Completed", r


def test_tamper_mismatch():
    r = client.post("/api/demo/scenarios/tamper_mismatch").json()
    assert r["status"] == "Rejected"
    assert "mismatch" in r["reason"].lower()


def test_replay():
    r = client.post("/api/demo/scenarios/replay").json()
    assert r["first"]["status"] == "Completed"
    assert r["second"]["status"] == "Rejected"
    assert "replay" in r["second"]["reason"].lower()


def test_two_approver():
    r = client.post("/api/demo/scenarios/two_approver").json()
    assert r["afterOneApprover"]["status"] == "Held"
    assert r["afterTwoApprovers"]["status"] == "Completed"


def test_cooldown():
    r = client.post("/api/demo/scenarios/cooldown").json()
    assert r["duringCooldown"]["status"] == "Held"
    assert "cooldown" in r["duringCooldown"]["reason"].lower()
    assert r["afterCooldown"]["status"] == "Completed"


def test_caps():
    r = client.post("/api/demo/scenarios/caps").json()
    assert r["overPerTxCap"]["status"] == "Rejected"
    assert "per-transaction" in r["overPerTxCap"]["reason"]
    assert r["first400k"]["status"] == "Completed"
    assert r["second400k"]["status"] == "Completed"
    assert r["overDailyBudget"]["status"] == "Rejected"
    assert "daily" in r["overDailyBudget"]["reason"].lower()


def test_pause():
    r = client.post("/api/demo/scenarios/pause").json()
    assert r["whilePaused"]["status"] == "Rejected"
    assert "pause" in r["whilePaused"]["reason"].lower()
    assert r["afterUnpause"]["status"] == "Completed"


def test_expiry():
    r = client.post("/api/demo/scenarios/expiry").json()
    assert r["expiredSignature"]["status"] == "Rejected"
    assert "expired" in r["expiredSignature"]["reason"].lower()


def test_risk_hold_and_supervisor_approve():
    r = client.post("/api/demo/scenarios/risk_hold").json()
    assert r["heldForReview"]["status"] == "Held"
    tx_id = r["heldForReview"]["txId"]
    # Supervisor approves -> pipeline resumes and completes.
    res = client.post(f"/api/requests/{tx_id}/review",
                      json={"decision": "approve", "note": "verified vendor"}).json()
    assert res["status"] == "Completed", res


def test_supervisor_cannot_override_mandatory_failure():
    # Tampered request is rejected at integrity; there is no held item to review.
    r = client.post("/api/demo/scenarios/tamper_mismatch").json()
    assert r["status"] == "Rejected"
    # Reviewing a non-held tx must fail.
    resp = client.post(f"/api/requests/{r['txId']}/review",
                       json={"decision": "approve"})
    assert resp.status_code == 400


def test_non_allowlisted_beneficiary():
    client.post("/api/demo/reset")
    r = client.post("/api/pipeline/run", json={
        "amount": 10000, "beneficiaryId": "BEN-DEMO-99",
        "approvers": ["0xbb1ddba985B12f858bbF0B30751e192c5f11C99F"],
    }).json()
    assert r["status"] == "Rejected"
    assert "allowlist" in r["reason"].lower()


def test_audit_and_events_recorded():
    client.post("/api/demo/scenarios/happy_path")
    audit = client.get("/api/audit").json()
    state = client.get("/api/state").json()
    assert len(audit) > 0
    assert any(e["type"] == "Authorized" for e in state["events"])
    assert any(e["type"] == "PayoutCompleted" for e in state["events"])


if __name__ == "__main__":
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"PASS  {name}")
        except AssertionError as e:
            failed += 1
            print(f"FAIL  {name}: {e}")
    print(f"\n{len(tests) - failed}/{len(tests)} tests passed")
    sys.exit(1 if failed else 0)
