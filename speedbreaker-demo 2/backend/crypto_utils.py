"""
Cryptography helpers: HMAC-SHA256 request integrity (off-chain) and
EIP-712 typed-data signatures (approvals + risk attestation).

Boundary rule: the HMAC secret NEVER leaves the backend.
Only hashes and signatures go anywhere near the chain.
"""
import hashlib
import hmac
import json

from eth_account import Account
from eth_account.messages import encode_typed_data
from eth_utils import keccak

from backend import config as cfg

# ---------------------------------------------------------------- HMAC ----
def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def hmac_sign(payload: dict, secret: str) -> str:
    return hmac.new(secret.encode(), _canonical(payload), hashlib.sha256).hexdigest()


def hmac_verify(payload: dict, signature: str, secret: str) -> bool:
    return hmac.compare_digest(hmac_sign(payload, secret), signature)


# --------------------------------------------------------------- hashes ----
def beneficiary_hash(beneficiary_id: str) -> str:
    """Privacy-preserving on-chain key for a beneficiary (keccak256)."""
    return "0x" + keccak(beneficiary_id.encode()).hex()


def purpose_hash(purpose: str) -> str:
    return "0x" + keccak(purpose.encode()).hex()


# --------------------------------------------------------------- EIP-712 ----
def _domain() -> dict:
    return {
        "name": cfg.DOMAIN_NAME,
        "version": cfg.DOMAIN_VERSION,
        "chainId": cfg.CHAIN_ID,
        "verifyingContract": cfg.CONTRACT_ADDRESS,
    }


APPROVAL_TYPES = {
    "EIP712Domain": [
        {"name": "name", "type": "string"},
        {"name": "version", "type": "string"},
        {"name": "chainId", "type": "uint256"},
        {"name": "verifyingContract", "type": "address"},
    ],
    "PayoutApproval": [
        {"name": "transactionId", "type": "string"},
        {"name": "amount", "type": "uint256"},
        {"name": "beneficiaryHash", "type": "bytes32"},
        {"name": "purposeHash", "type": "bytes32"},
        {"name": "nonce", "type": "uint256"},
        {"name": "validUntil", "type": "uint256"},
    ],
}

RISK_TYPES = {
    "EIP712Domain": [
        {"name": "name", "type": "string"},
        {"name": "version", "type": "string"},
        {"name": "chainId", "type": "uint256"},
        {"name": "verifyingContract", "type": "address"},
    ],
    "RiskAttestation": [
        {"name": "transactionId", "type": "string"},
        {"name": "riskScore", "type": "uint256"},
        {"name": "decision", "type": "uint8"},  # 0=PASS, 1=HOLD, 2=FAIL
        {"name": "timestamp", "type": "uint256"},
        {"name": "validUntil", "type": "uint256"},
        {"name": "policyVersion", "type": "string"},
    ],
}

DECISION_TO_UINT = {"PASS": 0, "HOLD": 1, "FAIL": 2}


def approval_message(tx_id, amount, ben_hash, pur_hash, nonce, valid_until) -> dict:
    return {
        "types": APPROVAL_TYPES,
        "primaryType": "PayoutApproval",
        "domain": _domain(),
        "message": {
            "transactionId": tx_id,
            "amount": amount,
            "beneficiaryHash": ben_hash,
            "purposeHash": pur_hash,
            "nonce": nonce,
            "validUntil": valid_until,
        },
    }


def risk_message(tx_id, score, decision, timestamp, valid_until, policy_version) -> dict:
    return {
        "types": RISK_TYPES,
        "primaryType": "RiskAttestation",
        "domain": _domain(),
        "message": {
            "transactionId": tx_id,
            "riskScore": score,
            "decision": DECISION_TO_UINT[decision],
            "timestamp": timestamp,
            "validUntil": valid_until,
            "policyVersion": policy_version,
        },
    }


def sign_typed(message: dict, private_key: str) -> str:
    signed = Account.sign_message(encode_typed_data(full_message=message), private_key=private_key)
    return signed.signature.hex()


def recover_typed(message: dict, signature: str) -> str:
    return Account.recover_message(encode_typed_data(full_message=message), signature=signature)


def sign_approval(tx_id, amount, ben_hash, pur_hash, nonce, valid_until, private_key) -> str:
    return sign_typed(approval_message(tx_id, amount, ben_hash, pur_hash, nonce, valid_until), private_key)


def verify_approval(tx_id, amount, ben_hash, pur_hash, nonce, valid_until, signature) -> str:
    """Returns the recovered signer address."""
    return recover_typed(approval_message(tx_id, amount, ben_hash, pur_hash, nonce, valid_until), signature)


def sign_risk_attestation(tx_id, score, decision, timestamp, valid_until, policy_version, private_key) -> str:
    return sign_typed(risk_message(tx_id, score, decision, timestamp, valid_until, policy_version), private_key)


def verify_risk_attestation(tx_id, score, decision, timestamp, valid_until, policy_version, signature) -> str:
    return recover_typed(risk_message(tx_id, score, decision, timestamp, valid_until, policy_version), signature)
