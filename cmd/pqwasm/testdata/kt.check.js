"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

module.exports = (pq, root) => {
  const vectors = JSON.parse(fs.readFileSync(path.join(root, "kt/testdata/vectors.json")));
  const encode = (doc) => new TextEncoder().encode(JSON.stringify(doc));
  const decode = (bytes) => JSON.parse(new TextDecoder().decode(bytes));
  for (const { label, proof, found } of vectors.map_proofs) {
    const req = { root: vectors.map_root, label, proof };
    assert.deepEqual(decode(pq.ktVerifyMapProof(encode(req))), found);
    req.root = (req.root[0] === "0" ? "1" : "0") + req.root.slice(1);
    assert.match(pq.ktVerifyMapProof(encode(req)).error, /root mismatch/);
  }
  assert.match(pq.ktProveBatch(encode({}), encode({}), encode({})).error, /invalid label field/);
  return vectors.map_proofs.length * 2 + 1;
};
