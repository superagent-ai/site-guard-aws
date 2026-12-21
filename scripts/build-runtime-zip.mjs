#!/usr/bin/env node
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const srcDir = path.join(rootDir, "src");
const distDir = path.join(rootDir, "dist");
const outZip = path.join(distDir, "runtime.zip");
const files = ["decoy-lambda.mjs", "matcher.mjs", "sync-lambda.mjs", "waf-rules.mjs"];

fs.mkdirSync(distDir, { recursive: true });
const stageDir = fs.mkdtempSync(path.join(distDir, ".stage-"));

try {
  const fixedTime = new Date("2026-01-01T00:00:00.000Z");
  for (const name of files) {
    const dest = path.join(stageDir, name);
    fs.copyFileSync(path.join(srcDir, name), dest);
    fs.chmodSync(dest, 0o644);
    fs.utimesSync(dest, fixedTime, fixedTime);
  }
  fs.rmSync(outZip, { force: true });
  execFileSync("zip", ["-X", "-q", outZip, ...files], { cwd: stageDir });
  const buf = fs.readFileSync(outZip);
  const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
  fs.writeFileSync(`${outZip}.sha256`, `${sha256}  runtime.zip\n`);
  console.log(`Built ${outZip} (${buf.length} bytes)`);
  console.log(`SHA-256: ${sha256}`);
} finally {
  fs.rmSync(stageDir, { recursive: true, force: true });
}
