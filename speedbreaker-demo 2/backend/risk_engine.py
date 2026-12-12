"""
Off-chain risk engine: behavioral anomaly checks + NetworkX beneficiary graph.

Smart contracts cannot call Python/NetworkX, so this service returns a
SIGNED risk attestation that the contract verifies (see crypto_utils).

Fail-closed rule: if risk analysis throws, the payout is HELD, never approved.
"""
from dataclasses import dataclass, field

import networkx as nx

KNOWN_FRAUD = {"KNOWN-FRAUD-01", "KNOWN-FRAUD-02"}


def build_graph() -> nx.Graph:
    """Masked beneficiary relationship graph. Edge = shared device/account attribute."""
    g = nx.Graph()
    edges = [
        ("BEN-DEMO-27", "BEN-DEMO-31"),
        ("BEN-DEMO-27", "BEN-DEMO-42"),
        ("BEN-DEMO-88", "KNOWN-FRAUD-01"),  # shared device hash -> suspicious
        ("BEN-DEMO-88", "BEN-DEMO-90"),
        ("BEN-DEMO-90", "KNOWN-FRAUD-02"),
        ("BEN-DEMO-NEW", "BEN-DEMO-31"),
    ]
    g.add_edges_from(edges)
    return g


GRAPH = build_graph()


@dataclass
class RiskResult:
    score: int
    decision: str  # PASS | HOLD | FAIL
    reasons: list = field(default_factory=list)
    graph_info: dict = field(default_factory=dict)


def analyze(amount: int, beneficiary_id: str, purpose: str,
            is_new_beneficiary: bool = False, recent_payout_count: int = 0) -> RiskResult:
    score = 0
    reasons = []

    # --- behavioral rules (prototype heuristics) ---
    if amount > 200000:
        score += 20
        reasons.append("Large amount (> INR 2,00,000)")
    elif amount > 50000:
        score += 10
        reasons.append("Amount above INR 50,000")
    if is_new_beneficiary:
        score += 25
        reasons.append("New beneficiary (first payout)")
    if recent_payout_count >= 3:
        score += 20
        reasons.append("High payout velocity (>=3 payouts in last hour)")
    if amount > 0 and amount % 1000 == 0:
        score += 5
        reasons.append("Round amount")

    # --- beneficiary graph analysis (NetworkX) ---
    graph_info = {"connected_to_fraud": False, "hops": None, "degree": 0}
    if beneficiary_id in GRAPH:
        graph_info["degree"] = GRAPH.degree(beneficiary_id)
        for fraud in KNOWN_FRAUD:
            if fraud in GRAPH and nx.has_path(GRAPH, beneficiary_id, fraud):
                hops = nx.shortest_path_length(GRAPH, beneficiary_id, fraud)
                graph_info["connected_to_fraud"] = True
                graph_info["hops"] = hops
                score += 40
                reasons.append(f"Beneficiary graph: {hops} hop(s) from known fraud node {fraud}")
                break

    if score >= 70:
        decision = "FAIL"
    elif score >= 40:
        decision = "HOLD"
    else:
        decision = "PASS"
    return RiskResult(score=score, decision=decision, reasons=reasons, graph_info=graph_info)
