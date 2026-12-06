"use strict";

const fs = require("fs");
const http = require("http");
const path = require("path");

// Load optional .env.bat / .env keys when launched directly via `node server.js`
(function loadLocalEnvFiles() {
  for (const name of [".env.bat", ".env"]) {
    const p = path.join(__dirname, name);
    if (!fs.existsSync(p)) continue;
    try {
      const lines = fs.readFileSync(p, "utf8").split(/\r?\n/);
      for (const raw of lines) {
        const line = raw.trim();
        if (!line || line.startsWith("#") || line.startsWith("::") || /^rem\s/i.test(line)) continue;
        const cleaned = line.replace(/^set\s+/i, "").replace(/^export\s+/i, "").replace(/^"+|"+$/g, "");
        const eq = cleaned.indexOf("=");
        if (eq <= 0) continue;
        const key = cleaned.slice(0, eq).trim().replace(/^"+|"+$/g, "");
        const val = cleaned.slice(eq + 1).trim().replace(/^"+|"+$/g, "");
        if (key && !process.env[key]) {
          process.env[key] = val;
        }
      }
    } catch {
      // ignore env file read errors
    }
  }
})();

const defaultEventBus = require("./src/core/event-bus");
const defaultStorage = require("./src/core/storage");
const { createAuditLog } = require("./src/core/audit-log");
const { createSecurityGuard } = require("./src/api/security");
const { createRouter } = require("./src/api/router");
const aiddSanctions = require("./src/ai/aidd-sanctions");

function resolveBindHost(options = {}, env = process.env) {
  if (typeof options.host === "string" && options.host.trim()) {
    return options.host.trim();
  }
  if (typeof env.TEPEGOZ_HOST === "string" && env.TEPEGOZ_HOST.trim()) {
    return env.TEPEGOZ_HOST.trim();
  }
  if (typeof env.ARGUS_HOST === "string" && env.ARGUS_HOST.trim()) {
    return env.ARGUS_HOST.trim();
  }
  if (env.TEPEGOZ_LAN === "1" || env.ARGUS_LAN === "1") {
    return "0.0.0.0";
  }
  return "127.0.0.1";
}

function resolveAppMode(options = {}, env = process.env) {
  const raw = String(options.appMode || env.TEPEGOZ_APP_MODE || "all").trim().toLowerCase();
  return raw === "kyc" || raw === "osint" ? raw : "all";
}

function createApp(options = {}) {
  const appMode = resolveAppMode(options, process.env);
  const baseDir = path.resolve(options.baseDir || __dirname);
  const defaultDataDir =
    appMode === "kyc"
      ? path.join(baseDir, "data-kyc")
      : appMode === "osint"
      ? path.join(baseDir, "data-osint")
      : baseDir;
  const dataDir = path.resolve(
    options.dataDir || process.env.TEPEGOZ_DATA_DIR || process.env.ARGUS_DATA_DIR || defaultDataDir
  );
  const defaultLockName =
    appMode === "kyc"
      ? ".tepegoz-kyc.lock"
      : appMode === "osint"
      ? ".tepegoz-osint.lock"
      : ".argus.lock";
  const lockPath = path.resolve(
    options.lockPath ||
      options.lockFile ||
      process.env.TEPEGOZ_LOCK_FILE ||
      process.env.ARGUS_LOCK_FILE ||
      path.join(dataDir, defaultLockName)
  );
  const host = resolveBindHost(options, process.env);
  const defaultPort = appMode === "kyc" ? 4546 : appMode === "osint" ? 4547 : 4545;
  const initialPort =
    options.port !== undefined
      ? Number(options.port)
      : Number(process.env.PORT || process.env.TEPEGOZ_PORT || process.env.ARGUS_PORT || defaultPort);

  const eventBus = options.eventBus || defaultEventBus;
  const storage = options.storage || defaultStorage;
  const enableInstanceLock =
    options.enableInstanceLock !== undefined
      ? Boolean(options.enableInstanceLock)
      : options.useLock !== undefined
      ? Boolean(options.useLock)
      : true;

  const SECURITY_FILE = path.join(dataDir, "security.json");
  const AUDIT_LOG_FILE = path.join(dataDir, "audit-log.json");

  let activePort = initialPort;
  let initialized = false;
  let started = false;
  let closed = false;
  let lockAcquired = false;
  let securityGuard = null;
  let requestHandler = null;

  function initState() {
    if (initialized) return;
    initialized = true;

    securityGuard = createSecurityGuard({
      securityFile: SECURITY_FILE,
      storage,
      initialConfig: options.security || {},
    });

    requestHandler = createRouter({
      appMode,
      dataDir,
      eventBus,
      storage,
      securityGuard,
      auditLog: createAuditLog({ filePath: AUDIT_LOG_FILE, storage }),
      getActivePort: () => activePort,
      ...(options.taintTracker ? { taintTracker: options.taintTracker } : {}),
      ...(typeof options.corpReconRunner === "function" ? { corpReconRunner: options.corpReconRunner } : {}),
      ...(typeof options.batchScreenFn === "function" ? { batchScreenFn: options.batchScreenFn } : {}),
      ...(typeof options.documentAnalyzer === "function" ? { documentAnalyzer: options.documentAnalyzer } : {}),
    });
  }

  const server = http.createServer((req, res) => {
    if (!requestHandler) {
      res.writeHead(503, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ ok: false, error: "Server not started" }));
      return;
    }
    return requestHandler(req, res);
  });
  server.headersTimeout = 15000;
  server.keepAliveTimeout = 10000;
  server.requestTimeout = 65000;
  server.maxHeadersCount = 64;
  server.maxRequestsPerSocket = 200;

  async function start(overridePort) {
    if (started) return { port: activePort, host, server };
    const targetPort = overridePort !== undefined ? Number(overridePort) : initialPort;

    fs.mkdirSync(dataDir, { recursive: true });
    if (appMode === "kyc" || appMode === "osint") {
      const legacyDataDir = path.join(baseDir, "data");
      if (legacyDataDir !== dataDir && fs.existsSync(legacyDataDir)) {
        const seedFiles =
          appMode === "kyc"
            ? ["aidd-sanctions-cache.json", "aidd-ledger.json"]
            : ["osint-cases.json"];
        for (const fname of seedFiles) {
          const src = path.join(legacyDataDir, fname);
          const dst = path.join(dataDir, fname);
          if (!fs.existsSync(dst) && fs.existsSync(src)) {
            try {
              fs.copyFileSync(src, dst);
            } catch {
              // ignore non-fatal seed copy errors
            }
          }
        }
      }
    }
    if (enableInstanceLock) {
      const lock = storage.acquireInstanceLock(lockPath, targetPort);
      if (!lock.acquired) {
        const err = new Error(
          `[TEPEGÖZ] Zaten çalışan bir örnek var (PID: ${lock.existingPid}, Port: ${lock.existingPort ?? "?"}). Çift yazma önlendi.`
        );
        err.code = "EINSTANCE_LOCKED";
        err.lock = lock;
        throw err;
      }
      lockAcquired = true;
    }

    try {
      initState();

      await new Promise((resolve, reject) => {
        const onError = (err) => {
          server.off("listening", onListening);
          reject(err);
        };
        const onListening = () => {
          server.off("error", onError);
          const addr = server.address();
          activePort = addr && typeof addr === "object" ? addr.port : targetPort;
          if (lockAcquired && targetPort === 0) {
            storage.updateInstanceLockPort?.(lockPath, activePort);
          }
          started = true;
          resolve();
        };
        server.once("error", onError);
        server.once("listening", onListening);
        server.listen(targetPort, host);
      });

      if (appMode !== "osint" && options.skipWarmup !== true) {
        const cacheFile = path.join(dataDir, "aidd-sanctions-cache.json");
        if (fs.existsSync(cacheFile)) {
          const warmTimer = setTimeout(() => {
            if (!closed) {
              try {
                aiddSanctions.warmupSanctionsIndex({ dataDir });
              } catch {
                // ignore background warmup errors
              }
            }
          }, 50);
          warmTimer.unref?.();
        }
      }

      return { port: activePort, host, server };
    } catch (err) {
      if (lockAcquired) {
        storage.releaseInstanceLock(lockPath);
        lockAcquired = false;
      }
      throw err;
    }
  }

  async function stop() {
    if (closed) return;
    closed = true;

    if (typeof eventBus.closeAllClients === "function") {
      eventBus.closeAllClients({ destroy: false });
    } else if (typeof eventBus.shutdown === "function") {
      eventBus.shutdown();
    }

    if (server.listening) {
      server.closeIdleConnections?.();
      await new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections?.();
      });
    }

    await storage.flushWriteQueues?.();

    if (lockAcquired) {
      storage.releaseInstanceLock(lockPath);
      lockAcquired = false;
    }
    started = false;
  }

  return {
    server,
    start,
    stop,
    close: stop,
    shutdown: stop,
    getPort: () => activePort,
    getHost: () => host,
    getAppMode: () => appMode,
    getRouter: () => requestHandler,
    getEventBus: () => eventBus,
    getStorage: () => storage,
  };
}

async function startServer(options = {}) {
  const app = createApp(options);
  await app.start(options.port);
  return app;
}

if (require.main === module) {
  process.on("uncaughtException", (err) => {
    console.error("[TEPEGÖZ Guard uncaughtException]", err.message);
  });
  process.on("unhandledRejection", (reason) => {
    console.error("[TEPEGÖZ Guard unhandledRejection]", reason);
  });

  let activeApp = null;
  let shuttingDown = false;

  const gracefulShutdown = async (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[TEPEGÖZ] ${signal} alındı, temiz kapatılıyor...`);
    const forceTimer = setTimeout(() => process.exit(1), 5000);
    forceTimer.unref?.();
    try {
      if (activeApp) {
        await activeApp.stop();
      }
      process.exit(0);
    } catch (err) {
      console.error("[TEPEGÖZ] Kapatma hatası:", err);
      process.exit(1);
    }
  };

  process.on("SIGINT", () => gracefulShutdown("SIGINT"));
  process.on("SIGTERM", () => gracefulShutdown("SIGTERM"));
  process.on("exit", () => {
    if (activeApp) {
      defaultStorage.releaseInstanceLock();
    }
  });

  startServer()
    .then((app) => {
      activeApp = app;
      const port = app.getPort();
      const boundHost = app.getHost();
      const mode = typeof app.getAppMode === "function" ? app.getAppMode() : "all";
      if (mode === "kyc") {
        console.log(`TEPEGÖZ Kurumsal Uyum (KYC) aktif (${boundHost}): http://localhost:${port}`);
      } else if (mode === "osint") {
        console.log(`TEPEGÖZ Dijital İz (OSINT) aktif (${boundHost}): http://localhost:${port}`);
      } else {
        console.log(
          `TEPEGÖZ v7.0 aktif (${boundHost}): http://localhost:${port}/kyc | OSINT: http://localhost:${port}/osint | Birleşik: http://localhost:${port}/tepegoz`
        );
      }
    })
    .catch((err) => {
      if (err && err.code === "EINSTANCE_LOCKED") {
        console.log(err.message);
        process.exit(0);
      }
      console.error("[TEPEGÖZ] Başlatma hatası:", err);
      process.exit(1);
    });
}

module.exports = {
  createApp,
  createServerInstance: createApp,
  startServer,
  resolveBindHost,
  resolveAppMode,
};
