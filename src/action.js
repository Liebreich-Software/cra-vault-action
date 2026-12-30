"use strict";

/**
 * GitHub Actions runner entrypoint (`using: node20`).
 * Zero runtime dependencies, zero network calls.
 */

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { scanWorkspace, toSarif, renderJobSummary } = require("./scanner");
const { verifyManifestFile } = require("./verifier");

function getInput(name, fallback = "") {
  const key = `INPUT_${name.replace(/ /g, "_").toUpperCase()}`;
  const val = process.env[key];
  return val === undefined ? fallback : String(val).trim();
}

function setOutput(name, value) {
  const outFile = process.env.GITHUB_OUTPUT;
  if (!outFile) return;
  const safeVal = String(value ?? "");
  const delim = `EOF_${crypto.randomBytes(8).toString("hex")}`;
  fs.appendFileSync(outFile, `${name}<<${delim}\n${safeVal}\n${delim}\n`, "utf8");
}

function appendSummary(markdown) {
  const summaryFile = process.env.GITHUB_STEP_SUMMARY;
  if (!summaryFile) return;
  fs.appendFileSync(summaryFile, `${markdown}\n`, "utf8");
}

function writeFileSafe(targetPath, content) {
  if (!targetPath) return "";
  const resolved = path.resolve(targetPath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, content, "utf8");
  return targetPath;
}

function shouldFail(failOn, report) {
  const mode = String(failOn || "none").toLowerCase();
  if (mode === "none" || mode === "") return false;
  if (mode === "kev") return report.kevMatches.some((m) => m.confidence !== "product_token_watch");
  if (mode === "retention-gap") return report.retentionGaps.length > 0;
  if (mode === "ai-disclosure") return report.summary.aiDisclosureGap;
  if (mode === "any") {
    return (
      report.kevMatches.some((m) => m.confidence !== "product_token_watch") ||
      report.retentionGaps.length > 0 ||
      report.summary.aiDisclosureGap ||
      report.parseErrors.length > 0
    );
  }
  throw new Error(`unsupported_fail_on_value: ${mode}`);
}

function runAction() {
  const verifyManifest = getInput("verify-manifest", "");
  if (verifyManifest) {
    const res = verifyManifestFile(verifyManifest, {
      jwkPath: getInput("verify-jwk", "") || null,
      jwksPath: getInput("verify-jwks", "") || null,
      bundleDir: getInput("verify-bundle-dir", "") || null,
    });
    setOutput("status", res.valid ? "verified" : "invalid");
    setOutput("manifest_valid", res.valid ? "true" : "false");
    setOutput("packages_count", "0");
    setOutput("kev_matches", "0");
    setOutput("retention_gaps", "0");
    setOutput("ai_sdks_found", "0");
    setOutput("security_policy_present", "false");
    setOutput("sarif_path", "");
    setOutput("report_path", "");
    appendSummary(
      `## CRA-Vault Offline Ed25519 Manifest Verification — \`${res.valid ? "VALID" : "INVALID"}\`\n\n` +
        `- **Reason:** \`${res.reason}\`\n` +
        `- **Key ID:** \`${res.kid || "n/a"}\`\n` +
        `- **Bundle Files Checked:** ${res.filesChecked}\n`
    );
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    return res.valid ? 0 : 1;
  }

  const scanPath = path.resolve(getInput("path", "."));
  const failOn = getInput("fail-on", "none");
  const sarifPath = getInput("sarif-path", "cra-vault-report.sarif");
  const reportPath = getInput("report-path", "cra-vault-report.json");
  const art14Ts = getInput("art14-awareness-timestamp", "");
  const includeProductWatch = getInput("include-product-watch", "false").toLowerCase() === "true";

  const report = scanWorkspace(scanPath, {
    art14AwarenessTimestamp: art14Ts || undefined,
    includeProductWatch,
  });

  const writtenSarif = sarifPath ? writeFileSafe(sarifPath, JSON.stringify(toSarif(report), null, 2) + "\n") : "";
  const writtenReport = reportPath ? writeFileSafe(reportPath, JSON.stringify(report, null, 2) + "\n") : "";

  setOutput("status", report.status);
  setOutput("packages_count", String(report.summary.packagesCount));
  setOutput("kev_matches", String(report.summary.kevMatches));
  setOutput("retention_gaps", String(report.summary.retentionGaps));
  setOutput("ai_sdks_found", String(report.summary.aiSdksFound));
  setOutput("security_policy_present", report.summary.securityPolicyPresent ? "true" : "false");
  setOutput("sarif_path", writtenSarif);
  setOutput("report_path", writtenReport);
  setOutput("manifest_valid", "");

  appendSummary(renderJobSummary(report));

  process.stdout.write(
    `[CRA-Vault Action] status=${report.status} packages=${report.summary.packagesCount} ` +
      `kev=${report.summary.kevMatches} retention_gaps=${report.summary.retentionGaps} ` +
      `ai_sdks=${report.summary.aiSdksFound} security_policy=${report.summary.securityPolicyPresent}\n`
  );

  return shouldFail(failOn, report) ? 1 : 0;
}

if (require.main === module) {
  try {
    const code = runAction();
    process.exit(code);
  } catch (err) {
    process.stderr.write(`::error::CRA-Vault Action failed: ${err.message}\n`);
    process.exit(1);
  }
}

module.exports = { runAction, shouldFail };
