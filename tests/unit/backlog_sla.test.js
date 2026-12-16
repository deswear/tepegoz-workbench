const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { analyzeBacklogSla } = require("../../src/ai/aidd-cases");

const AS_OF = Date.parse("2026-01-01T00:00:00.000Z");
const hoursAgo = (hours) => new Date(AS_OF - hours * 3600000).toISOString();

describe("analyzeBacklogSla", () => {
  it("returns empty metrics and ignores closed cases", () => {
    assert.deepEqual(analyzeBacklogSla([], { asOfMs: AS_OF }), {
      openCount: 0, breachedCount: 0, atRiskCount: 0, averageOpenAgeHours: 0, breachedCaseIds: [],
    });
    assert.equal(analyzeBacklogSla([{ id: "closed", status: "CLOSED", createdAt: hoursAgo(100) }], { asOfMs: AS_OF }).breachedCount, 0);
  });

  it("uses inclusive at-risk and breach boundaries", () => {
    const result = analyzeBacklogSla([
      { id: "risk", status: "OPEN", createdAt: hoursAgo(36) },
      { id: "breach", status: "OPEN", createdAt: hoursAgo(48) },
      { id: "safe", status: "OPEN", createdAt: hoursAgo(35.99) },
    ], { asOfMs: AS_OF });
    assert.equal(result.atRiskCount, 2);
    assert.equal(result.breachedCount, 1);
    assert.equal(result.averageOpenAgeHours, (36 + 48 + 35.99) / 3);
  });

  it("orders breached IDs oldest first and ignores invalid timestamps", () => {
    const result = analyzeBacklogSla([
      { id: "newer", status: "OPEN", createdAt: hoursAgo(60) },
      { id: "older", status: "OPEN", createdAt: hoursAgo(72) },
      { id: "invalid", status: "OPEN", createdAt: "not-a-date" },
      { id: "future", status: "OPEN", createdAt: new Date(AS_OF + 1).toISOString() },
    ], { asOfMs: AS_OF });
    assert.deepEqual(result.breachedCaseIds, ["older", "newer"]);
    assert.equal(result.openCount, 2);
  });
});
