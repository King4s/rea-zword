#!/usr/bin/env node
/**
 * Cross-platform setup helper for the REA 7.2.0 + Zword 0.2.7 hybrid stack.
 * Downloads Zword v0.2.7 (if missing), prepares an owner-only data root
 * (`store` + `state`), and prints or writes a ready-to-use `mcp_config.json`.
 */
import { execFileSync } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const ZWORD_VERSION = "0.2.7";
const RELEASE_BASE = `https://github.com/sai2fast/zword/releases/download/v${ZWORD_VERSION}`;
const REPO_ROOT = resolve(fileURLToPath(new URL("../", import.meta.url)));

const { values } = parseArgs({
  options: {
    "install-dir": { type: "string" },
    "data-dir": { type: "string" },
    "symbol-path": { type: "string" },
    "print-config": { type: "boolean", default: false },
    "write-config": { type: "string" },
    "skip-download": { type: "boolean", default: false },
    "default-provider": { type: "string", default: "zword" },
    concurrency: { type: "string", default: "4" },
    help: { type: "boolean", default: false },
  },
});

if (values.help) {
  console.log(`Usage: node scripts/setup-zword-hybrid.mjs [options]

Options:
  --install-dir <dir>       Where zword / zword-mcp binaries live
  --data-dir <dir>          Owner-only parent for store/ and state/
  --symbol-path <paths>     Optional ZWORD_SYMBOL_PATH (PE PDB search dirs)
  --default-provider <id>   REA_ANALYSIS_PROVIDER value (default: zword)
  --concurrency <n>         REA_ZWORD_CONCURRENCY (1..8, default: 4)
  --print-config            Print mcp_config.json to stdout
  --write-config <file>     Write mcp_config.json (creates .bak if existing)
  --skip-download           Do not download Zword binaries
  --help                    Show this help`);
  process.exit(0);
}

const isWin = process.platform === "win32";
const defaultInstallDir = isWin
  ? join(homedir(), "Tools", "zword")
  : join(homedir(), ".local", "share", "zword", "bin");
const defaultDataDir = isWin
  ? join(homedir(), "Tools", "zword-data")
  : join(homedir(), ".local", "share", "zword-data");

const installDir = resolve(values["install-dir"] ?? defaultInstallDir);
const dataDir = resolve(values["data-dir"] ?? defaultDataDir);
const storeDir = join(dataDir, "store");
const stateDir = join(dataDir, "state");
const zwordBin = join(installDir, isWin ? "zword.exe" : "zword");
const zwordMcpBin = join(installDir, isWin ? "zword-mcp.exe" : "zword-mcp");

const toPosix = (p) => p.replaceAll("\\", "/");

const releaseAsset = () => {
  const key = `${process.platform}-${process.arch}`;
  switch (key) {
    case "win32-x64":
      return `zword-v${ZWORD_VERSION}-x86_64-pc-windows-msvc.zip`;
    case "win32-arm64":
      return `zword-v${ZWORD_VERSION}-aarch64-pc-windows-msvc.zip`;
    case "linux-x64":
      return `zword-v${ZWORD_VERSION}-x86_64-unknown-linux-gnu.tar.gz`;
    case "linux-arm64":
      return `zword-v${ZWORD_VERSION}-aarch64-unknown-linux-gnu.tar.gz`;
    case "darwin-arm64":
      return `zword-v${ZWORD_VERSION}-aarch64-apple-darwin.tar.gz`;
    default:
      throw new Error(
        `Unsupported platform/arch for Zword v${ZWORD_VERSION}: ${key}`,
      );
  }
};

const findFiles = (root, wanted, out = []) => {
  for (const entry of readdirSync(root)) {
    const full = join(root, entry);
    const st = statSync(full);
    if (st.isDirectory()) findFiles(full, wanted, out);
    else if (wanted.has(entry)) out.push(full);
  }
  return out;
};

const ensureZwordInstalled = () => {
  if (existsSync(zwordBin) && existsSync(zwordMcpBin)) return;
  if (values["skip-download"]) {
    throw new Error(
      `Zword binaries not found in ${installDir} (--skip-download set).`,
    );
  }
  const asset = releaseAsset();
  const url = `${RELEASE_BASE}/${asset}`;
  const work = join(tmpdir(), `zword-setup-${Date.now()}`);
  const archive = join(work, asset);
  const extracted = join(work, "extract");
  mkdirSync(extracted, { recursive: true });
  mkdirSync(installDir, { recursive: true });
  try {
    console.error(`Downloading ${url} ...`);
    execFileSync(isWin ? "curl.exe" : "curl", ["-sSL", "-o", archive, url], {
      stdio: "inherit",
    });
    if (asset.endsWith(".zip")) {
      execFileSync(
        "powershell",
        [
          "-NoProfile",
          "-Command",
          `Expand-Archive -Path '${archive}' -DestinationPath '${extracted}' -Force`,
        ],
        { stdio: "inherit" },
      );
    } else {
      execFileSync("tar", ["-xzf", archive, "-C", extracted], {
        stdio: "inherit",
      });
    }
    const wanted = new Set([
      isWin ? "zword.exe" : "zword",
      isWin ? "zword-mcp.exe" : "zword-mcp",
      "LICENSE",
      "THIRD-PARTY-NOTICES.txt",
    ]);
    for (const found of findFiles(extracted, wanted)) {
      const name = found.split(/[/\\]/u).pop();
      const target = join(installDir, name);
      copyFileSync(found, target);
      if (!isWin && (name === "zword" || name === "zword-mcp")) {
        chmodSync(target, 0o755);
      }
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
};

const ensureOwnerOnlyDataDir = () => {
  if (!existsSync(dataDir)) {
    mkdirSync(dataDir, { recursive: true });
    if (isWin) {
      const whoami = execFileSync("whoami", ["/user", "/fo", "csv", "/nh"], {
        encoding: "utf8",
      }).trim();
      const sidMatch = /S-1-5-[0-9-]+/u.exec(whoami);
      if (sidMatch) {
        execFileSync(
          "icacls",
          [
            dataDir,
            "/inheritance:r",
            "/grant:r",
            `*${sidMatch[0]}:(OI)(CI)F`,
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
          ],
          { stdio: "inherit" },
        );
      }
    } else {
      chmodSync(dataDir, 0o700);
    }
  }
  mkdirSync(storeDir, { recursive: true });
  mkdirSync(stateDir, { recursive: true });
};

const buildConfig = () => {
  const env = {
    REA_ZWORD_COMMAND: toPosix(zwordBin),
    REA_ZWORD_MCP_COMMAND: toPosix(zwordMcpBin),
    REA_ZWORD_STORE_DIR: toPosix(storeDir),
    ZWORD_STATE_DIR: toPosix(stateDir),
    REA_ZWORD_CONCURRENCY: String(values.concurrency),
    REA_ANALYSIS_PROVIDER: String(values["default-provider"]),
  };
  if (values["symbol-path"]) {
    env.ZWORD_SYMBOL_PATH = values["symbol-path"];
  }
  if (process.env.GHIDRA_INSTALL_DIR) {
    env.GHIDRA_INSTALL_DIR = toPosix(process.env.GHIDRA_INSTALL_DIR);
  }
  if (process.env.JAVA_HOME) {
    env.JAVA_HOME = toPosix(process.env.JAVA_HOME);
  }
  return {
    mcpServers: {
      rea: {
        command: toPosix(process.execPath),
        args: [toPosix(join(REPO_ROOT, "scripts", "rea.mjs")), "mcp"],
        env,
      },
      zword: {
        command: toPosix(zwordMcpBin),
        args: [
          "--store",
          toPosix(storeDir),
          "--allow-path-open",
          "--tools",
          "compact",
          "--structured-content",
        ],
        env: {
          ZWORD_STATE_DIR: toPosix(stateDir),
          ...(values["symbol-path"]
            ? { ZWORD_SYMBOL_PATH: values["symbol-path"] }
            : {}),
        },
      },
    },
  };
};

if (!values["print-config"] || values["write-config"]) {
  ensureZwordInstalled();
  ensureOwnerOnlyDataDir();
}
const configJson = `${JSON.stringify(buildConfig(), null, 2)}\n`;

if (values["write-config"]) {
  const target = resolve(values["write-config"]);
  mkdirSync(dirname(target), { recursive: true });
  if (existsSync(target)) copyFileSync(target, `${target}.bak`);
  writeFileSync(target, configJson, "utf8");
  console.error(`Wrote hybrid MCP config to ${target}`);
}
if (values["print-config"] || !values["write-config"]) {
  process.stdout.write(configJson);
}
