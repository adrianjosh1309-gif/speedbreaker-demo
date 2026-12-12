// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title SpeedBreakerGateway
/// @notice On-chain payout security gateway (prototype).
///         Enforces: EIP-712 approvals, two-person rule above threshold,
///         beneficiary allowlist + cooldown, per-tx + daily caps, emergency
///         pause, expiry inside the signed payload, replay protection via
///         consumed nonces, and a signed off-chain risk attestation.
/// @dev    The Python backend (backend/chain.py) mirrors this contract
///         exactly so the demo runs without a node. Deploy with Hardhat
///         for the real on-chain version. NO real funds move here.
contract SpeedBreakerGateway {
    enum TxState { Pending, Held, Authorized, Rejected, Completed }
    enum RiskDecision { Pass, Hold, Fail }

    struct PayoutApproval {
        string transactionId;
        uint256 amount;
        bytes32 beneficiaryHash;
        bytes32 purposeHash;
        uint256 nonce;
        uint256 validUntil;
    }

    struct RiskAttestation {
        string transactionId;
        uint256 riskScore;
        RiskDecision decision;
        uint256 timestamp;
        uint256 validUntil;
        string policyVersion;
    }

    struct TxRecord {
        TxState state;
        uint256 amount;
        bytes32 beneficiaryHash;
        uint256 nonce;
        uint256 validUntil;
        address[] approvers;
        RiskAttestation attestation;
        bool hasAttestation;
        string reason;
    }

    // ---- config (demo defaults; owner can update) ----
    address public owner;
    address public pauser;
    address public riskSigner;
    uint256 public twoApproverThreshold = 100_000; // INR 1,00,000
    uint256 public perTxCap = 500_000;             // INR 5,00,000
    uint256 public dailyCap = 1_000_000;           // INR 10,00,000
    uint256 public cooldownSeconds = 86_400;       // 24 hours

    // ---- state ----
    bool public paused;
    mapping(bytes32 => uint256) public consumedNonces;      // nonce => 1 if used
    mapping(bytes32 => uint256) public beneficiaryAddedAt;  // hash => timestamp (0 = absent)
    mapping(bytes32 => bool) public beneficiaryActive;
    mapping(uint256 => uint256) public dailySpend;          // UTC day index => amount
    mapping(string => TxRecord) private txs;

    // ---- EIP-712 ----
    bytes32 public immutable DOMAIN_SEPARATOR;
    bytes32 constant APPROVAL_TYPEHASH = keccak256(
        "PayoutApproval(string transactionId,uint256 amount,bytes32 beneficiaryHash,bytes32 purposeHash,uint256 nonce,uint256 validUntil)"
    );
    bytes32 constant RISK_TYPEHASH = keccak256(
        "RiskAttestation(string transactionId,uint256 riskScore,uint8 decision,uint256 timestamp,uint256 validUntil,string policyVersion)"
    );

    // ---- events ----
    event RequestCreated(string indexed txId, uint256 amount, bytes32 beneficiaryHash, uint256 nonce);
    event ApprovalRecorded(string indexed txId, address indexed approver);
    event RiskAttestationSubmitted(string indexed txId, uint256 riskScore, RiskDecision decision);
    event Authorized(string indexed txId, uint256 amount, uint256 dailySpent);
    event Held(string indexed txId, string reason);
    event Rejected(string indexed txId, string reason);
    event PayoutCompleted(string indexed txId);
    event Paused(address indexed actor);
    event Unpaused(address indexed actor);
    event BeneficiaryAdded(bytes32 indexed beneficiaryHash, string label);
    event LimitsUpdated(uint256 perTxCap, uint256 dailyCap, uint256 twoApproverThreshold);

    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }
    modifier onlyPauser() { require(msg.sender == pauser, "not pauser"); _; }

    constructor(address _pauser, address _riskSigner) {
        owner = msg.sender;
        pauser = _pauser;
        riskSigner = _riskSigner;
        DOMAIN_SEPARATOR = keccak256(abi.encode(
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256(bytes("SpeedBreakerGateway")),
            keccak256(bytes("1")),
            block.chainid,
            address(this)
        ));
    }

    // ------------------------------------------------------------ admin ----
    function setPaused(bool _paused) external onlyPauser {
        paused = _paused;
        emit _paused ? Paused(msg.sender) : Unpaused(msg.sender);
    }

    function addBeneficiary(bytes32 beneficiaryHash, string calldata label) external onlyOwner {
        beneficiaryAddedAt[beneficiaryHash] = block.timestamp;
        beneficiaryActive[beneficiaryHash] = true;
        emit BeneficiaryAdded(beneficiaryHash, label);
    }

    function setLimits(uint256 _perTxCap, uint256 _dailyCap, uint256 _threshold) external onlyOwner {
        perTxCap = _perTxCap;
        dailyCap = _dailyCap;
        twoApproverThreshold = _threshold;
        emit LimitsUpdated(_perTxCap, _dailyCap, _threshold);
    }

    // ----------------------------------------------------------- request ---
    function createRequest(
        string calldata txId,
        uint256 amount,
        bytes32 beneficiaryHash,
        bytes32 purposeHash,
        uint256 nonce,
        uint256 validUntil
    ) external {
        TxRecord storage t = txs[txId];
        require(t.state == TxState.Pending && t.amount == 0, "tx exists");
        t.state = TxState.Pending;
        t.amount = amount;
        t.beneficiaryHash = beneficiaryHash;
        t.nonce = nonce;
        t.validUntil = validUntil;
        purposeHashes[txId] = purposeHash;
        emit RequestCreated(txId, amount, beneficiaryHash, nonce);
    }

    /// @notice Record an approver's EIP-712 signature. Idempotent per approver.
    function approve(string calldata txId, bytes calldata signature) external {
        TxRecord storage t = txs[txId];
        require(t.state == TxState.Pending || t.state == TxState.Held, "tx not approvable");
        bytes32 digest = _approvalDigest(txId, t.amount, t.beneficiaryHash, _purposeHashOf(txId), t.nonce, t.validUntil);
        address signer = _recover(digest, signature);
        for (uint256 i = 0; i < t.approvers.length; i++) {
            if (t.approvers[i] == signer) return; // same wallet cannot count twice
        }
        t.approvers.push(signer);
        emit ApprovalRecorded(txId, signer);
    }

    /// @notice Submit the backend's signed risk attestation (Solidity cannot call Python).
    function submitRiskAttestation(
        string calldata txId,
        RiskAttestation calldata att,
        bytes calldata signature
    ) external {
        TxRecord storage t = txs[txId];
        bytes32 digest = _riskDigest(att);
        require(_recover(digest, signature) == riskSigner, "bad risk signature");
        t.attestation = att;
        t.hasAttestation = true;
        attestationSigs[txId] = signature;
        emit RiskAttestationSubmitted(txId, att.riskScore, att.decision);
    }

    // ---------------------------------------------------------- authorize --
    /// @notice Run all contract rules. Consumes nonce + updates daily spend
    ///         atomically on success (no race past the rules).
    function authorize(string calldata txId) external {
        TxRecord storage t = txs[txId];
        require(t.state == TxState.Pending || t.state == TxState.Held, "tx final");

        if (paused) { _reject(txId, "Emergency pause active"); return; }
        if (consumedNonces[_nonceKey(t.nonce)] == 1) { _reject(txId, "Replay: nonce consumed"); return; }
        if (block.timestamp > t.validUntil) { _reject(txId, "Authorization expired"); return; }

        if (!beneficiaryActive[t.beneficiaryHash]) { _reject(txId, "Beneficiary not allowlisted"); return; }
        if (block.timestamp < beneficiaryAddedAt[t.beneficiaryHash] + cooldownSeconds) {
            _hold(txId, "Beneficiary cooldown active"); return;
        }

        if (t.amount > perTxCap) { _reject(txId, "Exceeds per-transaction cap"); return; }
        uint256 day = block.timestamp / 1 days; // UTC day index
        if (dailySpend[day] + t.amount > dailyCap) { _reject(txId, "Exceeds daily budget"); return; }

        uint256 required = t.amount >= twoApproverThreshold ? 2 : 1;
        if (t.approvers.length < required) { _hold(txId, "Insufficient distinct approvers"); return; }

        if (!t.hasAttestation) { _hold(txId, "Risk attestation missing"); return; }
        if (_recover(_riskDigest(t.attestation), _attestationSig(txId)) != riskSigner) {
            _reject(txId, "Invalid risk attestation"); return;
        }
        if (t.attestation.decision != RiskDecision.Pass) { _hold(txId, "Risk decision not PASS"); return; }
        if (block.timestamp > t.attestation.validUntil) { _reject(txId, "Risk attestation expired"); return; }

        consumedNonces[_nonceKey(t.nonce)] = 1;
        dailySpend[day] += t.amount;
        t.state = TxState.Authorized;
        t.reason = "All checks passed";
        emit Authorized(txId, t.amount, dailySpend[day]);
    }

    /// @notice Simulated payout gateway completion (demo only, no real funds).
    function markCompleted(string calldata txId) external {
        TxRecord storage t = txs[txId];
        require(t.state == TxState.Authorized, "not authorized");
        t.state = TxState.Completed;
        emit PayoutCompleted(txId);
    }

    // -------------------------------------------------------------- views --
    function getTx(string calldata txId) external view returns (TxRecord memory) {
        return txs[txId];
    }

    function cooldownRemaining(bytes32 beneficiaryHash) external view returns (uint256) {
        uint256 added = beneficiaryAddedAt[beneficiaryHash];
        if (added == 0) return type(uint256).max;
        uint256 eligibleAt = added + cooldownSeconds;
        return block.timestamp >= eligibleAt ? 0 : eligibleAt - block.timestamp;
    }

    function todaySpend() external view returns (uint256) {
        return dailySpend[block.timestamp / 1 days];
    }

    // ------------------------------------------------------------ helpers --
    // NOTE: purposeHash is bound into the EIP-712 digest at approve() time via
    // the stored record in the full implementation; this prototype stores the
    // hash alongside the request for digest reconstruction.
    mapping(string => bytes32) private purposeHashes;
    mapping(string => bytes) private attestationSigs;

    function _purposeHashOf(string calldata txId) internal view returns (bytes32) {
        return purposeHashes[txId];
    }

    function _attestationSig(string calldata txId) internal view returns (bytes memory) {
        return attestationSigs[txId];
    }

    function _nonceKey(uint256 nonce) internal pure returns (bytes32) {
        return keccak256(abi.encode(nonce));
    }

    function _reject(string calldata txId, string memory reason) internal {
        txs[txId].state = TxState.Rejected;
        txs[txId].reason = reason;
        emit Rejected(txId, reason);
    }

    function _hold(string calldata txId, string memory reason) internal {
        txs[txId].state = TxState.Held;
        txs[txId].reason = reason;
        emit Held(txId, reason);
    }

    function _approvalDigest(string memory txId, uint256 amount, bytes32 benHash,
                             bytes32 purHash, uint256 nonce, uint256 validUntil)
        internal view returns (bytes32)
    {
        bytes32 structHash = keccak256(abi.encode(
            APPROVAL_TYPEHASH,
            keccak256(bytes(txId)),
            amount,
            benHash,
            purHash,
            nonce,
            validUntil
        ));
        return keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash));
    }

    function _riskDigest(RiskAttestation memory att) internal view returns (bytes32) {
        bytes32 structHash = keccak256(abi.encode(
            RISK_TYPEHASH,
            keccak256(bytes(att.transactionId)),
            att.riskScore,
            uint8(att.decision),
            att.timestamp,
            att.validUntil,
            keccak256(bytes(att.policyVersion))
        ));
        return keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash));
    }

    function _recover(bytes32 digest, bytes memory signature) internal pure returns (address) {
        require(signature.length == 65, "bad signature length");
        bytes32 r; bytes32 s; uint8 v;
        assembly {
            r := mload(add(signature, 32))
            s := mload(add(signature, 64))
            v := byte(0, mload(add(signature, 96)))
        }
        return ecrecover(digest, v, r, s);
    }
}
