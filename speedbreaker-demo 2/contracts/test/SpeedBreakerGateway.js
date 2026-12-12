const { expect } = require("chai");
const { ethers } = require("hardhat");

// Demo wallets derived from public seeds (same as backend/config.py).
const demoKey = (seed) => ethers.keccak256(ethers.toUtf8Bytes(seed));
const approverA = new ethers.Wallet(demoKey("speedbreaker-demo-approver-a"));
const approverB = new ethers.Wallet(demoKey("speedbreaker-demo-approver-b"));
const pauser = new ethers.Wallet(demoKey("speedbreaker-demo-pauser"));
const riskSigner = new ethers.Wallet(demoKey("speedbreaker-demo-risk-signer"));

const BEN_HASH = ethers.keccak256(ethers.toUtf8Bytes("BEN-DEMO-27"));
const PUR_HASH = ethers.keccak256(ethers.toUtf8Bytes("Vendor payment (demo)"));

async function signApproval(gw, wallet, txId, amount, nonce, validUntil) {
  const domain = {
    name: "SpeedBreakerGateway", version: "1",
    chainId: 31337, verifyingContract: await gw.getAddress(),
  };
  const types = {
    PayoutApproval: [
      ["transactionId", "string"], ["amount", "uint256"],
      ["beneficiaryHash", "bytes32"], ["purposeHash", "bytes32"],
      ["nonce", "uint256"], ["validUntil", "uint256"],
    ],
  };
  const value = { transactionId: txId, amount, beneficiaryHash: BEN_HASH,
                  purposeHash: PUR_HASH, nonce, validUntil };
  return wallet.signTypedData(domain, types, value);
}

async function signRisk(gw, txId, score, decision, ts, validUntil) {
  const domain = {
    name: "SpeedBreakerGateway", version: "1",
    chainId: 31337, verifyingContract: await gw.getAddress(),
  };
  const types = {
    RiskAttestation: [
      ["transactionId", "string"], ["riskScore", "uint256"], ["decision", "uint8"],
      ["timestamp", "uint256"], ["validUntil", "uint256"], ["policyVersion", "string"],
    ],
  };
  const value = { transactionId: txId, riskScore: score, decision,
                  timestamp: ts, validUntil, policyVersion: "risk-policy-v1" };
  return riskSigner.signTypedData(domain, types, value);
}

describe("SpeedBreakerGateway", function () {
  let gw, owner;
  const now = () => Math.floor(Date.now() / 1000);

  beforeEach(async function () {
    [owner] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory("SpeedBreakerGateway");
    gw = await Factory.deploy(pauser.address, riskSigner.address);
    await gw.waitForDeployment();
    // Established beneficiary: added 30 days ago (past cooldown).
    await gw.addBeneficiary(BEN_HASH, "BEN-DEMO-27");
    await ethers.provider.send("evm_increaseTime", [30 * 24 * 3600]);
    await ethers.provider.send("evm_mine", []);
  });

  async function makeTx(txId, amount, nonce, validUntil, approvers) {
    await gw.createRequest(txId, amount, BEN_HASH, PUR_HASH, nonce, validUntil);
    for (const w of approvers) {
      await gw.approve(txId, await signApproval(gw, w, txId, amount, nonce, validUntil));
    }
    const ts = now();
    const att = { transactionId: txId, riskScore: 10, decision: 0,
                  timestamp: ts, validUntil: ts + 300, policyVersion: "risk-policy-v1" };
    await gw.submitRiskAttestation(txId, att, await signRisk(gw, txId, 10, 0, ts, ts + 300));
  }

  it("authorizes a valid low-value payout with one approver", async function () {
    const vu = now() + 900;
    await makeTx("TX-1", 50000, 1, vu, [approverA]);
    await gw.authorize("TX-1");
    const t = await gw.getTx("TX-1");
    expect(t.state).to.equal(2n); // Authorized
    await gw.markCompleted("TX-1");
    expect((await gw.getTx("TX-1")).state).to.equal(4n); // Completed
  });

  it("holds an above-threshold payout until a second distinct approver signs", async function () {
    const vu = now() + 900;
    await makeTx("TX-2", 250000, 2, vu, [approverA]);
    await gw.authorize("TX-2");
    expect((await gw.getTx("TX-2")).state).to.equal(1n); // Held
    await gw.approve("TX-2", await signApproval(gw, approverB, "TX-2", 250000, 2, vu));
    await gw.authorize("TX-2");
    expect((await gw.getTx("TX-2")).state).to.equal(2n); // Authorized
  });

  it("rejects a replayed nonce", async function () {
    const vu = now() + 900;
    await makeTx("TX-3", 50000, 3, vu, [approverA]);
    await gw.authorize("TX-3");
    await makeTx("TX-3b", 50000, 3, vu, [approverA]);
    await gw.authorize("TX-3b");
    expect((await gw.getTx("TX-3b")).state).to.equal(3n); // Rejected
  });

  it("rejects an expired authorization", async function () {
    await makeTx("TX-4", 50000, 4, now() - 60, [approverA]);
    await gw.authorize("TX-4");
    expect((await gw.getTx("TX-4")).state).to.equal(3n); // Rejected
  });

  it("rejects a payout over the per-transaction cap", async function () {
    const vu = now() + 900;
    await makeTx("TX-5", 600000, 5, vu, [approverA, approverB]);
    await gw.authorize("TX-5");
    expect((await gw.getTx("TX-5")).state).to.equal(3n); // Rejected
  });

  it("blocks new authorizations while paused", async function () {
    const vu = now() + 900;
    await makeTx("TX-6", 50000, 6, vu, [approverA]);
    await gw.connect(pauser).setPaused(true);
    await gw.authorize("TX-6");
    expect((await gw.getTx("TX-6")).state).to.equal(3n); // Rejected
  });

  it("rejects a payout to a non-allowlisted beneficiary", async function () {
    const vu = now() + 900;
    const otherHash = ethers.keccak256(ethers.toUtf8Bytes("BEN-DEMO-99"));
    await gw.createRequest("TX-7", 50000, otherHash, PUR_HASH, 7, vu);
    await gw.approve("TX-7", await signApproval(gw, approverA, "TX-7", 50000, 7, vu));
    const ts = now();
    const att = { transactionId: "TX-7", riskScore: 5, decision: 0,
                  timestamp: ts, validUntil: ts + 300, policyVersion: "risk-policy-v1" };
    await gw.submitRiskAttestation("TX-7", att, await signRisk(gw, "TX-7", 5, 0, ts, ts + 300));
    await gw.authorize("TX-7");
    expect((await gw.getTx("TX-7")).state).to.equal(3n); // Rejected
  });
});
