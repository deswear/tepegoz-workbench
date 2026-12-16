"use strict";
const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { summarizeCaseBacklog } = require("../../src/ai/aidd-cases");

describe("summarizeCaseBacklog", () => {
  it("normalizes statuses and counts closed aliases", () => {
    assert.deepEqual(summarizeCaseBacklog([
      { status: "OPEN" }, { status: " closed " }, { status: "Resolved" },
      { status: "ARCHIVED" }, { status: "in_review" },
    ]), {
      total: 5, openCount: 2, closedCount: 3,
      byStatus: { open: 1, closed: 1, resolved: 1, archived: 1, in_review: 1 },
    });
  });
  it("handles non-array input", () => {
    assert.deepEqual(summarizeCaseBacklog(null), { total: 0, openCount: 0, closedCount: 0, byStatus: {} });
  });
});
