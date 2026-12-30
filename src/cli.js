#!/usr/bin/env node
"use strict";

/**
 * Local Zero-Egress CLI for `cra-vault-action`.
 *
 * Usage:
 *   node src/cli.js scan [dir] [--sarif <file>] [--report <file>] [--art14 <iso>] [--fail-on none|kev|retention-gap|ai-disclosure|any] [--json]
 *   node src/cli.js verify <manifest.json> (--jwk <file> | --jwks <file> | --allow-embedded-key) [--dir <bundle-dir>] [--json]
 */

const fs = require("node:fs");
const path = require("node:path");
const { scanWorkspace, toSarif } = require("./scanner");
const { verifyManifestFile } = require("./verifier");
const { shouldFail } = require("./action");

function usage() {
  process.stderr.write(
    "Usage:\n" +
      "  cra-vault-check scan [dir] [--sarif <file>] [--report <file>] [--art14 <iso>] [--include-product-watch] [--fail-on none|kev|retention-gap|ai-disclosure|any] [--json]\n" +
      "  cra-vault-check verify <manifest.json> (--jwk <file> | --jwks <file> | --allow-embedded-key) [--dir <bundle-dir>] [--json]\n"
  );
}

function main() {
  const argv = process.argv.slice(2);
  const cmd = argv[0];
  if (!cmd || cmd === "-h" || cmd === "--help") {
    usage();
    process.exit(cmd ? 0 : 2);
  }

  if (cmd === "scan") {
    let targetDir = ".";
    let sarifPath = "";
    let reportPath = "";
    let art14Ts = "";
    let failOn = "none";
    let includeProductWatch = false;
    let asJson = false;

    for (let i = 1; i < argv.length; i += 1) {
      const tok = argv[i];
      if (tok === "--sarif") sarifPath = argv[++i] || "";
      else if (tok === "--report") reportPath = argv[++i] || "";
      else if (tok === "--art14") art14Ts = argv[++i] || "";
      else if (tok === "--fail-on") failOn = argv[++i] || "none";
      else if (tok === "--include-product-watch") includeProductWatch = true;
      else if (tok === "--json") asJson = true;
      else if (tok.startsWith("-")) {
        process.stderr.write(`Unknown option: ${tok}\n`);
        process.exit(2);
      } else {
        targetDir = tok;
      }
    }

    const report = scanWorkspace(path.resolve(targetDir), {
      art14AwarenessTimestamp: art14Ts || undefined,
      includeProductWatch,
    });
    if (sarifPath) {
      fs.mkdirSync(path.dirname(path.resolve(sarifPath)), { recursive: true });
      fs.writeFileSync(path.resolve(sarifPath), JSON.stringify(toSarif(report), null, 2) + "\n", "utf8");
    }
    if (reportPath) {
      fs.mkdirSync(path.dirname(path.resolve(reportPath)), { recursive: true });
      fs.writeFileSync(path.resolve(reportPath), JSON.stringify(report, null, 2) + "\n", "utf8");
    }
    if (asJson) {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      const s = report.summary;
      process.stdout.write(
        `[CRA-Vault] status=${report.status} packages=${s.packagesCount} kev=${s.kevMatches} ` +
          `retention_gaps=${s.retentionGaps} ai_sdks=${s.aiSdksFound} security_policy=${s.securityPolicyPresent}\n`
      );
    }
    process.exit(shouldFail(failOn, report) ? 1 : 0);
  }

  if (cmd === "verify") {
    let manifestPath = "";
    let jwkPath = "";
    let jwksPath = "";
    let bundleDir = "";
    let allowEmbeddedKey = false;
    let asJson = false;

    for (let i = 1; i < argv.length; i += 1) {
      const tok = argv[i];
      if (tok === "--jwk") jwkPath = argv[++i] || "";
      else if (tok === "--jwks") jwksPath = argv[++i] || "";
      else if (tok === "--dir") bundleDir = argv[++i] || "";
      else if (tok === "--allow-embedded-key") allowEmbeddedKey = true;
      else if (tok === "--json") asJson = true;
      else if (tok.startsWith("-")) {
        process.stderr.write(`Unknown option: ${tok}\n`);
        process.exit(2);
      } else if (!manifestPath) {
        manifestPath = tok;
      } else {
        process.stderr.write(`Unexpected argument: ${tok}\n`);
        process.exit(2);
      }
    }

    if (!manifestPath) {
      usage();
      process.exit(2);
    }
    const res = verifyManifestFile(manifestPath, {
      jwkPath: jwkPath || null,
      jwksPath: jwksPath || null,
      bundleDir: bundleDir || null,
      allowEmbeddedKey,
    });
    if (asJson) {
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    } else {
      process.stdout.write(
        `[${res.valid ? "VALID" : "INVALID"}] reason=${res.reason} kid=${res.kid || "n/a"} filesChecked=${res.filesChecked}\n`
      );
    }
    process.exit(res.valid ? 0 : 1);
  }

  usage();
  process.exit(2);
}

main();
