"use strict";

const fs = require("fs");
const path = require("path");
const { createApp } = require("../server");

function isExplicitlyDisabled(val) {
  if (val === undefined) return false;
  const normalized = String(val).trim().toLowerCase();
  return normalized === "0" || normalized === "false" || normalized === "off" || normalized === "no";
}

function applyServerlessDefaults(env = process.env) {
  if (!env.ARGUS_TRUST_PROXY) {
    env.ARGUS_TRUST_PROXY = "1";
  }
  if (!env.TEPEGOZ_ALLOW_ANY_HOST) {
    env.TEPEGOZ_ALLOW_ANY_HOST = "1";
  }
  if (
    !isExplicitlyDisabled(env.ARGUS_DEMO_MODE) &&
    !isExplicitlyDisabled(env.TEPEGOZ_DEMO_MODE) &&
    !env.ARGUS_DEMO_MODE &&
    !env.TEPEGOZ_DEMO_MODE
  ) {
    env.ARGUS_DEMO_MODE = "1";
  }
  if (!isExplicitlyDisabled(env.TEPEGOZ_SANDBOX_DEMO) && !env.TEPEGOZ_SANDBOX_DEMO) {
    env.TEPEGOZ_SANDBOX_DEMO = "1";
  }
}

let cachedApp = null;

function ensureServerlessApp() {
  applyServerlessDefaults(process.env);
  if (!cachedApp) {
    const dataDir = path.resolve(
      process.env.TEPEGOZ_DATA_DIR || process.env.ARGUS_DATA_DIR || "/tmp/tepegoz-data"
    );
    fs.mkdirSync(dataDir, { recursive: true });
    const app = createApp({
      enableInstanceLock: false,
      skipWarmup: true,
      dataDir,
    });
    app.init();
    cachedApp = app;
  }
  return cachedApp;
}

function resetServerlessApp() {
  cachedApp = null;
}

async function handler(req, res) {
  const app = ensureServerlessApp();
  if (req && typeof req.url === "string") {
    if (req.url === "/api/index") {
      req.url = "/";
    } else if (req.url.startsWith("/api/index?")) {
      req.url = "/" + req.url.slice("/api/index".length);
    }
  }
  const router = app.getRouter();
  return router(req, res);
}

handler.ensureServerlessApp = ensureServerlessApp;
handler.resetServerlessApp = resetServerlessApp;
handler.applyServerlessDefaults = applyServerlessDefaults;

module.exports = handler;
