import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { subject } from "../build/verify.mjs";
import { createVerifier } from "./verifier.mjs";

const [raw, ...invalid] = readFileSync("build/tokens", "utf8").trim().split("\n");
const key = readFileSync("build/key");
assert.equal(subject(key, raw), "Zoë");
assert.equal(subject(key, invalid[0]), null);
const verifier = createVerifier(key, "https://issuer.example", "orders");
try {
  assert.equal(verifier.subject(raw), "Zoë");
  for (const token of invalid) assert.equal(verifier.subject(token), null);
  assert.equal(verifier.subject(raw + "\0"), null);
} finally {
  verifier.close();
}
assert.throws(() => verifier.subject(raw), /closed/);
