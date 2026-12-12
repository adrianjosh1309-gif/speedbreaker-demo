"""
Run all SpeedBreaker demo scenarios from the terminal (no server needed).

Usage (from project root):
    python scripts/run_demo.py
"""
import sys

sys.path.insert(0, ".")

from fastapi.testclient import TestClient  # noqa: E402

from backend.main import app  # noqa: E402

SCENARIOS = [
    ("1. Valid low-risk payment", "happy_path"),
    ("2. Tampered request (approval mismatch)", "tamper_mismatch"),
    ("3. Replay attack (reused nonce)", "replay"),
    ("4. Two-person approval above threshold", "two_approver"),
    ("5. New-beneficiary cooldown", "cooldown"),
    ("6. Per-tx cap + daily budget", "caps"),
    ("7. Emergency circuit breaker (pause)", "pause"),
    ("8. Expired EIP-712 signature", "expiry"),
    ("9. Risk/graph alert -> supervisor queue", "risk_hold"),
]


def show(title, result, indent="  "):
    print(f"\n{title}")
    if isinstance(result, dict) and "steps" in result:
        print(f"{indent}=> {result['status']}: {result['reason']}")
        for s in result["steps"]:
            print(f"{indent}   [{s['outcome']:<6}] {s['step']} — {s['reason']}")
    else:
        for k, v in result.items():
            show(k, v, indent + "  ")


def main():
    client = TestClient(app)
    print("=" * 70)
    print("SpeedBreaker — on-chain payout security gateway (prototype demo)")
    print("Synthetic data only. No real funds move.")
    print("=" * 70)
    for title, name in SCENARIOS:
        show(title, client.post(f"/api/demo/scenarios/{name}").json())
    print("\nDone. Start the dashboard with:  uvicorn backend.main:app --reload")
    print("Then open http://127.0.0.1:8000")


if __name__ == "__main__":
    main()
