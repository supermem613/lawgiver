#!/usr/bin/env node
// Cross-platform zero-dependency Lawgiver bootstrap wrapper (Node 18+).
// Precedence: LAWGIVER_BIN -> local `lawgiver` on PATH -> cached release in ~/.lawgiver/bin/<tag>/ -> auto-download from GitHub Releases.
// Defaults to `latest` (cached 24h) or reads optional `.lawgiver/version` / LAWGIVER_VERSION to pin a specific tag.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const REPO = process.env.LAWGIVER_REPO || "supermem613/lawgiver";
const IS_WIN = process.platform === "win32";
const BIN_NAME = IS_WIN ? "lawgiver.exe" : "lawgiver";
const LATEST_TTL_MS = 24 * 60 * 60 * 1000;

function readRequestedVersion() {
  if (process.env.LAWGIVER_VERSION) {
    return process.env.LAWGIVER_VERSION.trim();
  }
  const versionFile = path.join(process.cwd(), ".lawgiver", "version");
  if (fs.existsSync(versionFile)) {
    const raw = fs.readFileSync(versionFile, "utf8").trim();
    if (raw) return raw;
  }
  return "latest";
}

function findOnPath() {
  const pathEnv = process.env.PATH || "";
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, BIN_NAME);
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      return candidate;
    }
  }
  return null;
}

function platformAsset() {
  const osName =
    process.platform === "win32"
      ? "windows"
      : process.platform === "darwin"
        ? "darwin"
        : process.platform === "linux"
          ? "linux"
          : null;
  const arch =
    process.arch === "x64" ? "x86_64" : process.arch === "arm64" ? "aarch64" : null;
  if (!osName || !arch) {
    throw new Error(`Unsupported platform: ${process.platform}/${process.arch}`);
  }
  const ext = IS_WIN ? "zip" : "tar.gz";
  return { asset: `lawgiver-${osName}-${arch}.${ext}`, ext };
}

async function resolveTag(requested, cacheRoot) {
  if (requested !== "latest") {
    return requested.startsWith("v") ? requested : `v${requested}`;
  }
  const latestFile = path.join(cacheRoot, "latest.txt");
  if (fs.existsSync(latestFile)) {
    const stat = fs.statSync(latestFile);
    const cachedTag = fs.readFileSync(latestFile, "utf8").trim();
    if (cachedTag && Date.now() - stat.mtimeMs < LATEST_TTL_MS) {
      return cachedTag;
    }
  }
  const resp = await fetch(`https://github.com/${REPO}/releases/latest`, {
    method: "HEAD",
    redirect: "follow",
  });
  if (!resp.ok) {
    if (fs.existsSync(latestFile)) {
      const stale = fs.readFileSync(latestFile, "utf8").trim();
      if (stale) return stale;
    }
    throw new Error(`Failed to resolve latest release for ${REPO}: HTTP ${resp.status}`);
  }
  const tag = resp.url.replace(/\/+$/, "").split("/").pop();
  if (!tag || tag === "latest" || tag === "releases") {
    throw new Error(`Unexpected redirect URL resolving latest release: ${resp.url}`);
  }
  fs.mkdirSync(cacheRoot, { recursive: true });
  fs.writeFileSync(latestFile, `${tag}\n`, "utf8");
  return tag;
}

async function downloadAndCache(tag, cacheRoot) {
  const { asset, ext } = platformAsset();
  const targetDir = path.join(cacheRoot, tag);
  const binPath = path.join(targetDir, BIN_NAME);
  if (fs.existsSync(binPath)) {
    return binPath;
  }

  const baseUrl = `https://github.com/${REPO}/releases/download/${tag}`;
  const [archiveResp, checksumsResp] = await Promise.all([
    fetch(`${baseUrl}/${asset}`, { redirect: "follow" }),
    fetch(`${baseUrl}/checksums.txt`, { redirect: "follow" }),
  ]);
  if (!archiveResp.ok) {
    throw new Error(`Failed to download ${baseUrl}/${asset}: HTTP ${archiveResp.status}`);
  }
  if (!checksumsResp.ok) {
    throw new Error(`Failed to download checksums.txt: HTTP ${checksumsResp.status}`);
  }

  const archiveBuf = Buffer.from(await archiveResp.arrayBuffer());
  const checksumsText = await checksumsResp.text();
  let expected = null;
  for (const line of checksumsText.split(/\r?\n/)) {
    const m = line.match(/^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$/);
    if (m && m[2] === asset) {
      expected = m[1].toLowerCase();
      break;
    }
  }
  if (!expected) {
    throw new Error(`Checksum for ${asset} not found in checksums.txt`);
  }

  const actual = createHash("sha256").update(archiveBuf).digest("hex").toLowerCase();
  if (actual !== expected) {
    throw new Error(`SHA-256 mismatch for ${asset}: expected ${expected}, got ${actual}`);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lawgiver-bootstrap-"));
  try {
    const archivePath = path.join(tmpDir, asset);
    fs.writeFileSync(archivePath, archiveBuf);
    fs.mkdirSync(targetDir, { recursive: true });

    const extract = IS_WIN
      ? spawnSync(
          "powershell",
          [
            "-NoProfile",
            "-Command",
            `Expand-Archive -Path '${archivePath.replace(/'/g, "''")}' -DestinationPath '${targetDir.replace(/'/g, "''")}' -Force`,
          ],
          { stdio: "inherit" }
        )
      : spawnSync("tar", ["-xzf", archivePath, "-C", targetDir], { stdio: "inherit" });

    if (extract.status !== 0) {
      throw new Error(`Failed to extract ${asset} (exit ${extract.status})`);
    }
    if (!IS_WIN) {
      fs.chmodSync(binPath, 0o755);
    }
    return binPath;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function resolveBinary() {
  if (process.env.LAWGIVER_BIN) {
    return process.env.LAWGIVER_BIN;
  }
  const requested = readRequestedVersion();
  // Prefer an already-installed PATH binary unless a specific version tag was pinned via env.
  if (!process.env.LAWGIVER_VERSION) {
    const onPath = findOnPath();
    if (onPath) return onPath;
  }
  const cacheRoot = path.join(os.homedir(), ".lawgiver", "bin");
  const tag = await resolveTag(requested, cacheRoot);
  return downloadAndCache(tag, cacheRoot);
}

const bin = await resolveBinary();
const res = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" });
if (res.error) {
  console.error(res.error.message);
  process.exit(2);
}
process.exit(res.status ?? 1);
