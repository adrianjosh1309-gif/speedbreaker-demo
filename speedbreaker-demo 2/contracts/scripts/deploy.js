const { ethers } = require("hardhat");

// Demo wallets derived from public seeds (same as backend/config.py).
// NEVER use these keys in production.
const demoKey = (seed) => ethers.keccak256(ethers.toUtf8Bytes(seed));
const pauser = new ethers.Wallet(demoKey("speedbreaker-demo-pauser"));
const riskSigner = new ethers.Wallet(demoKey("speedbreaker-demo-risk-signer"));

async function main() {
  const [deployer] = await ethers.getSigners();
  const Factory = await ethers.getContractFactory("SpeedBreakerGateway");
  const gw = await Factory.deploy(pauser.address, riskSigner.address);
  await gw.waitForDeployment();
  console.log("SpeedBreakerGateway deployed to:", await gw.getAddress());
  console.log("Deployer (owner):", deployer.address);
  console.log("Pauser:", pauser.address);
  console.log("Risk signer:", riskSigner.address);
  console.log("\nSet SPEEDBREAKER_CONTRACT_ADDRESS in .env to the address above.");
}

main().catch((e) => { console.error(e); process.exit(1); });
