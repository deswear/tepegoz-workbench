"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");

const { buildEntry, verifyChain } = require("../../src/core/audit-log");

describe("audit-log verifyChain fail-closed (#16)", () => {
  it("1. rejects non-array inputs with ok:false and reason:invalid_input", () => {
    for (const bad of ["not-an-array", null, undefined, {}, 123, true]) {
      const res = verifyChain(bad);
      assert.equal(res.ok, false, `Expected ok:false for ${JSON.stringify(bad)}`);
      assert.equal(res.length, 0);
      assert.equal(res.brokenAt, 0);
      assert.equal(res.reason, "invalid_input");
    }
  });

  it("2. accepts valid empty array and intact chains, rejects tampered chains and [null]", () => {
    assert.deepEqual(verifyChain([]), { ok: true, length: 0, brokenAt: null });

    const e1 = buildEntry(null, { tool: "t1", decision: "ALLOW" }, 1000);
    const e2 = buildEntry(e1, { tool: "t2", decision: "DENY" }, 2000);
    assert.deepEqual(verifyChain([e1, e2]), { ok: true, length: 2, brokenAt: null });

    const tampered = [e1, { ...e2, decision: "ALLOW" }];
    const badRes = verifyChain(tampered);
    assert.equal(badRes.ok, false);
    assert.equal(badRes.brokenAt, 2);

    const nullElem = verifyChain([null]);
    assert.equal(nullElem.ok, false);
    assert.equal(nullElem.brokenAt, 1);
  });
});
