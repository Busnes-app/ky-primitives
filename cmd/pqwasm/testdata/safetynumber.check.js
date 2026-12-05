"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

module.exports = (pq, root) => {
  const v = JSON.parse(fs.readFileSync(path.join(root, "kt/testdata/safety-number.json")));
  const bytes = (h) => Uint8Array.from(Buffer.from(h, "hex"));
  let ran = 0;
  for (const c of v.numbers) {
    for (const [a, b] of [[c.a, c.b], [c.b, c.a]]) {
      const got = pq.ktSafetyNumber(c.app, bytes(a), bytes(b));
      assert.equal(Buffer.from(got.digest).toString("hex"), c.digest, c.note);
      assert.equal(got.digits, c.digits, c.note);
      assert.equal(got.qr, c.qr, c.note);
      assert.equal(pq.ktVerifySafetyQR(c.app, bytes(a), bytes(b), c.qr), true, c.note);
      ran++;
    }
  }
  for (const c of v.invalid) {
    assert.match(pq.ktSafetyNumber(c.app, bytes(c.a), bytes(c.b)).error, /safety number needs/, c.note);
    ran++;
  }
  const want = { ok: null, mismatch: /does not match/, malformed: /malformed/ };
  for (const c of v.qr.cases) {
    const got = pq.ktVerifySafetyQR(v.qr.app, bytes(v.qr.a), bytes(v.qr.b), c.qr);
    if (c.result === "ok") assert.equal(got, true, c.note);
    else assert.match(got.error, want[c.result], c.note);
    ran++;
  }
  // Wrong argument types are refused, not coerced.
  assert.match(pq.ktSafetyNumber("kymessages", "a", "b").error, /wrong number or type/);
  assert.match(pq.ktVerifySafetyQR("kymessages", bytes(v.qr.a), bytes(v.qr.b)).error, /wrong number or type/);
  return ran + 2;
};
