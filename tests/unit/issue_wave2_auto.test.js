"use strict";
const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { truncateCleanly, foldTurkish } = require("../../src/core/text-utils");
const { buildEntry, verifyChain, createAuditLog } = require("../../src/core/audit-log");

describe("text-utils edge cases", () => {
  it("truncates cleanly at sentence, space, or hard boundary and handles nulls", () => {
    assert.equal(truncateCleanly(null, 10), "");
    assert.equal(truncateCleanly("Hello World. Test string!", 15), "Hello World.");
    assert.equal(truncateCleanly("Alpha Beta Gamma Delta", 15), "Alpha Beta");
    assert.equal(truncateCleanly("Supercalifragilisticexpialidocious", 10), "Supercalif");
  });

  it("folds Turkish characters and handles accents and uppercase I", () => {
    assert.equal(foldTurkish(null), "");
    assert.equal(foldTurkish("İSTANBUL IŞIK ÇÖPĞÜÂÎÛ"), "istanbul isik copguaiu");
  });
});

describe("audit-log edge cases", () => {
  it("detects chain tampering and handles invalid entry objects", () => {
    const e1 = buildEntry(null, { tool: "t1", decision: "ALLOW" }, 1000);
    const e2 = buildEntry(e1, { tool: "t2", decision: "DENY" }, 2000);
    assert.equal(verifyChain([e1, e2]).ok, true);

    const tampered = [e1, { ...e2, decision: "ALLOW" }];
    assert.equal(verifyChain(tampered).ok, false);
    assert.equal(verifyChain(tampered).brokenAt, 2);
    assert.equal(verifyChain([null]).ok, false);
    assert.equal(verifyChain("not-an-array").ok, true);
  });

  it("handles complex circular/unserializable args and caps maxEntries", () => {
    const log = createAuditLog({ maxEntries: 2 });
    const circular = { a: 1 };
    circular.self = circular;
    log.append({ tool: "t1", decision: "PASS", args: { num: 10n, err: new Error("fail"), circular } });
    log.append({ tool: "t2", decision: "PASS" });
    log.append({ tool: "t3", decision: "PASS" });

    assert.equal(log.list(10).length, 2);
    assert.equal(log.verify().ok, true);
  });
});
