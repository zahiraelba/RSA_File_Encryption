#!/usr/bin/env node
"use strict";

const { spawn, spawnSync } = require("child_process");
const fs = require("fs");
const http = require("http");
const path = require("path");

const UI_DIR = __dirname;
const PROJ_ROOT = path.resolve(UI_DIR, "..");
const BUILD_DIR = path.join(PROJ_ROOT, "build");
const PID_FILE = path.join(BUILD_DIR, "server.pid");
const LOG_FILE = path.join(BUILD_DIR, "server.log");
const PORT = Number(process.env.RSA_UI_PORT || 8765);
const URL_BASE = `http://127.0.0.1:${PORT}`;

function checkHealth(timeoutMs = 1000) {
  return new Promise((resolve) => {
    const req = http.get(`${URL_BASE}/api/status`, { timeout: timeoutMs }, (res) => {
      res.resume();
      resolve(res.statusCode === 200);
    });
    req.on("error", () => resolve(false));
    req.on("timeout", () => {
      req.destroy();
      resolve(false);
    });
  });
}

function readPid() {
  try {
    const raw = fs.readFileSync(PID_FILE, "utf8").trim();
    const pid = Number(raw);
    return Number.isInteger(pid) && pid > 0 ? pid : null;
  } catch {
    return null;
  }
}

function isPidAlive(pid) {
  if (!pid) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function findListeningPidOnPort(port) {
  if (process.platform !== "win32") return null;
  const res = spawnSync(
    "powershell",
    [
      "-NoProfile",
      "-Command",
      `(Get-NetTCPConnection -LocalPort ${port} -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty OwningProcess)`,
    ],
    { encoding: "utf8" }
  );
  const pid = Number((res.stdout || "").trim());
  return Number.isInteger(pid) && pid > 0 ? pid : null;
}

function stopServer() {
  const pids = new Set();
  const filePid = readPid();
  const portPid = findListeningPidOnPort(PORT);
  if (filePid) pids.add(filePid);
  if (portPid) pids.add(portPid);

  if (pids.size === 0) {
    if (fs.existsSync(PID_FILE)) fs.unlinkSync(PID_FILE);
    console.log("RSA File Encryption server is not running.");
    return false;
  }
  for (const pid of pids) {
    try {
      if (process.platform === "win32") {
        spawnSync("taskkill", ["/PID", String(pid), "/T", "/F"], { stdio: "ignore" });
      } else {
        process.kill(pid, "SIGTERM");
      }
    } catch {
      // Ignore if already exited
    }
  }
  if (fs.existsSync(PID_FILE)) fs.unlinkSync(PID_FILE);
  console.log(`Stopped RSA File Encryption server (PID ${[...pids].join(", ")}).`);
  return true;
}

function resolvePythonExecutable() {
  const candidates = process.platform === "win32" ? ["pythonw", "python"] : ["python3", "python"];
  for (const cmd of candidates) {
    const probe = spawnSync(cmd, ["--version"], { stdio: "ignore", windowsHide: true });
    if (probe.status === 0) return cmd;
  }
  throw new Error("Python runtime not found in PATH.");
}

async function waitUntilHealthy(maxWaitMs = 8000) {
  const start = Date.now();
  while (Date.now() - start < maxWaitMs) {
    if (await checkHealth(600)) return true;
    await new Promise((r) => setTimeout(r, 200));
  }
  return false;
}

async function startDetached() {
  if (await checkHealth()) {
    const existingPid = readPid() || findListeningPidOnPort(PORT);
    console.log(`RSA File Encryption UI is already running at ${URL_BASE}${existingPid ? ` (PID ${existingPid})` : ""}`);
    return;
  }

  fs.mkdirSync(BUILD_DIR, { recursive: true });
  const py = resolvePythonExecutable();
  const logFd = fs.openSync(LOG_FILE, "a");

  const child = spawn(py, [path.join(UI_DIR, "server.py")], {
    cwd: PROJ_ROOT,
    detached: true,
    windowsHide: true,
    stdio: ["ignore", logFd, logFd],
    env: { ...process.env, RSA_UI_PORT: String(PORT) },
  });

  child.unref();
  fs.closeSync(logFd);

  if (!child.pid) {
    throw new Error("Failed to spawn background server process.");
  }
  fs.writeFileSync(PID_FILE, `${child.pid}\n`, "utf8");

  const ready = await waitUntilHealthy();
  if (!ready) {
    throw new Error(`Server started (PID ${child.pid}) but did not respond at ${URL_BASE}. Check ${LOG_FILE}`);
  }

  const actualPid = findListeningPidOnPort(PORT) || child.pid;
  fs.writeFileSync(PID_FILE, `${actualPid}\n`, "utf8");

  console.log(`RSA File Encryption UI started in background (PID ${actualPid}).`);
  console.log(`Open: ${URL_BASE}`);
  console.log(`Stop: npm run stop`);
}

async function main() {
  const args = new Set(process.argv.slice(2));

  if (args.has("--stop")) {
    stopServer();
    return;
  }

  if (args.has("--status")) {
    const healthy = await checkHealth();
    const pid = readPid() || findListeningPidOnPort(PORT);
    if (healthy) {
      console.log(`Running at ${URL_BASE}${pid ? ` (PID ${pid})` : ""}`);
    } else if (isPidAlive(pid)) {
      console.log(`Process ${pid} alive, waiting for ${URL_BASE}`);
    } else {
      console.log("Not running.");
      process.exitCode = 1;
    }
    return;
  }

  if (args.has("--restart")) {
    stopServer();
    await new Promise((r) => setTimeout(r, 300));
  }

  await startDetached();

  if (args.has("--open") && process.platform === "win32") {
    spawn("cmd", ["/c", "start", "", URL_BASE], {
      detached: true,
      windowsHide: true,
      stdio: "ignore",
    }).unref();
  }
}

main().catch((err) => {
  console.error(err.message || err);
  process.exit(1);
});
