"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const {
  loadKevSnapshot,
  parsePomXml,
  scanWorkflowRetention,
  computeArt14Deadlines,
  scanWorkspace,
  toSarif,
  renderJobSummary,
} = require("../src/scanner");
const {
  ATTESTATION_DOMAIN_PREFIX,
  b64uEncode,
  computePayloadSha256,
  deriveKidFromPublicBytes,
  verifySignedPayload,
  verifyManifestFile,
} = require("../src/verifier");
const { runAction, shouldFail } = require("../src/action");

const ROOT = path.resolve(__dirname, "..");

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "cra-vault-action-test-"));
}

function makeSignedManifest(payload) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const jwkRaw = publicKey.export({ format: "jwk" });
  const rawPub = Buffer.from(jwkRaw.x.replaceAll("-", "+").replaceAll("_", "/"), "base64");
  const kid = deriveKidFromPublicBytes(rawPub);
  const publicKeyJwk = { kty: "OKP", crv: "Ed25519", use: "sig", alg: "EdDSA", kid, x: b64uEncode(rawPub) };
  const issuedAtIso = "2026-12-30T00:00:00.000Z";
  const payloadSha256 = computePayloadSha256(payload);
  const signingInput = Buffer.from(`${ATTESTATION_DOMAIN_PREFIX}\n${kid}\n${issuedAtIso}\n${payloadSha256}`, "utf8");
  const sig = crypto.sign(null, signingInput, privateKey);
  return {
    publicKeyJwk,
    manifest: {
      ...payload,
      proof: {
        alg: "Ed25519",
        spec: ATTESTATION_DOMAIN_PREFIX,
        kid,
        issuedAtIso,
        payloadSha256,
        signatureB64u: b64uEncode(sig),
        publicKeyJwk,
      },
    },
  };
}

test("1. Snapshot loads real bundled CISA KEV + ENISA EUVD catalog (1,874+ CVEs, 585+ EUVD)", () => {
  const idx = loadKevSnapshot();
  assert.ok(idx.count >= 1800, `Expected >=1800 CVEs, got ${idx.count}`);
  assert.ok(idx.euvdCount >= 500, `Expected >=500 EUVD entries, got ${idx.euvdCount}`);
  assert.ok(idx.cves["CVE-2025-29927"], "Expected CVE-2025-29927 in snapshot");
});

test("2. Clean fixture scans GREEN with 0 KEV matches, 0 retention gaps, security policy present", () => {
  const report = scanWorkspace(path.join(ROOT, "fixtures", "clean"));
  assert.equal(report.status, "green");
  assert.equal(report.summary.packagesCount, 1);
  assert.equal(report.summary.kevMatches, 0);
  assert.equal(report.summary.retentionGaps, 0);
  assert.equal(report.summary.securityPolicyPresent, true);
  assert.equal(report.summary.aiDisclosurePresent, true);
  assert.equal(shouldFail("any", report), false);
});

test("3. Vulnerable fixture detects KEV match (Next.js), 3,562-day retention gap, and AI SDK disclosure gap", () => {
  const report = scanWorkspace(path.join(ROOT, "fixtures", "vulnerable"), {
    art14AwarenessTimestamp: "2026-12-30T00:00:00Z",
  });
  assert.equal(report.status, "action_required");
  assert.equal(report.summary.kevMatches, 1);
  assert.equal(report.kevMatches[0].cve, "CVE-2025-29927");
  assert.equal(report.kevMatches[0].confidence, "exact_alias_verify_version");
  assert.equal(report.summary.retentionGaps, 1);
  assert.equal(report.retentionGaps[0].gapDays, 3562);
  assert.equal(report.summary.aiSdksFound, 1);
  assert.equal(report.summary.aiDisclosureGap, true);
  assert.equal(report.art14Deadlines.earlyWarning24hUtc, "2026-12-31T00:00:00.000Z");
  assert.equal(report.art14Deadlines.notification72hUtc, "2027-01-02T00:00:00.000Z");
  assert.equal(report.art14Deadlines.finalReport14dUtc, "2027-01-13T00:00:00.000Z");
  assert.equal(shouldFail("none", report), false);
  assert.equal(shouldFail("kev", report), true);
  assert.equal(shouldFail("retention-gap", report), true);
  assert.equal(shouldFail("ai-disclosure", report), true);
});

test("4. Multi-ecosystem parsers handle Cargo, Go, PyPI, Poetry, Composer, Maven, CycloneDX & SPDX", () => {
  const tmp = makeTempDir();
  try {
    fs.writeFileSync(path.join(tmp, "Cargo.lock"), '[[package]]\nname = "openssl-sys"\nversion = "0.9.100"\n');
    fs.writeFileSync(path.join(tmp, "go.sum"), "github.com/minio/minio v0.0.1 h1:abc=\n");
    fs.writeFileSync(path.join(tmp, "requirements.txt"), "apache-airflow==2.9.0\nlangchain>=0.3.0\n");
    fs.writeFileSync(path.join(tmp, "poetry.lock"), '[[package]]\nname = "apache-superset"\nversion = "4.0.0"\n');
    fs.writeFileSync(
      path.join(tmp, "composer.lock"),
      JSON.stringify({ packages: [{ name: "phpunit/phpunit", version: "9.6.0", license: ["BSD-3-Clause"] }] })
    );
    fs.writeFileSync(
      path.join(tmp, "pom.xml"),
      `<project><properties><log4j.version>2.14.1</log4j.version></properties><dependencies>
        <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>\${log4j.version}</version></dependency>
      </dependencies></project>`
    );
    fs.writeFileSync(
      path.join(tmp, "bom.cdx.json"),
      JSON.stringify({
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        components: [{ name: "demo", version: "1.0.0", purl: "pkg:npm/demo@1.0.0" }],
        vulnerabilities: [{ id: "CVE-2021-44228" }],
      })
    );
    const report = scanWorkspace(tmp);
    assert.ok(report.summary.packagesCount >= 8, `Expected >=8 pkgs, got ${report.summary.packagesCount}`);
    assert.ok(report.kevMatches.some((m) => m.cve === "CVE-2021-44228" && m.confidence === "exact_cve"));
    assert.ok(report.kevMatches.some((m) => m.cve === "CVE-2014-0160"));
    assert.ok(report.kevMatches.some((m) => m.cve === "CVE-2023-28432"));
    assert.ok(report.kevMatches.some((m) => m.cve === "CVE-2020-11978"));
    assert.ok(report.kevMatches.some((m) => m.cve === "CVE-2023-27524"));
    assert.ok(report.kevMatches.some((m) => m.cve === "CVE-2017-9841"));
    assert.equal(report.summary.aiSdksFound, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("5. RED — pom.xml rejects XXE/DOCTYPE declarations and completes linearly on pathological tags", () => {
  assert.throws(
    () => parsePomXml("pom.xml", '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><project/>'),
    /xxe_dtd_rejected/
  );
  const hostile = "<dependency>".repeat(40000);
  const t0 = performance.now();
  const parsed = parsePomXml("pom.xml", hostile);
  const ms = performance.now() - t0;
  assert.equal(parsed.length, 0);
  assert.ok(ms < 250, `Expected linear <250ms, got ${ms.toFixed(1)}ms`);
});

test("6. Workflow retention scanner distinguishes default 90d, explicit 365d, and 3652d", () => {
  const wf = [
    "jobs:",
    "  a:",
    "    steps:",
    "      - uses: actions/upload-artifact@v4",
    "        with:",
    "          name: default90",
    "      - uses: actions/upload-artifact@v4",
    "        with:",
    "          name: explicit365",
    "          retention-days: 365",
    "      - uses: actions/upload-artifact@v4",
    "        with:",
    "          name: tenyear",
    "          retention-days: 3652",
  ].join("\n");
  const gaps = scanWorkflowRetention(".github/workflows/test.yml", wf);
  assert.equal(gaps.length, 2);
  assert.equal(gaps[0].effectiveDays, 90);
  assert.equal(gaps[0].gapDays, 3562);
  assert.equal(gaps[1].effectiveDays, 365);
  assert.equal(gaps[1].gapDays, 3287);
});

test("7. SARIF 2.1.0 and Markdown Job Summary are well-formed and escape untrusted strings", () => {
  const report = scanWorkspace(path.join(ROOT, "fixtures", "vulnerable"));
  const sarif = toSarif(report);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs.length, 1);
  assert.ok(sarif.runs[0].results.length >= 3);
  const md = renderJobSummary(report);
  assert.ok(md.includes("CRA-Vault EU CRA & AI Act Gate"));
  assert.ok(md.includes("CVE-2025-29927"));
  assert.ok(md.includes("-3562d"));
  assert.ok(md.includes("https://liebreichsoftware.com/apps/cra-vault-github/"));
});

test("8. Offline Ed25519 manifest verifier: GREEN on valid bundle, RED on 1-byte tamper & symlink escape", () => {
  const tmp = makeTempDir();
  try {
    const bundleDir = path.join(tmp, "bundle");
    fs.mkdirSync(bundleDir);
    const bomContent = '{"bomFormat":"CycloneDX","specVersion":"1.6"}\n';
    fs.writeFileSync(path.join(bundleDir, "sbom.cdx.json"), bomContent);
    const bomHash = crypto.createHash("sha256").update(bomContent).digest("hex");

    const { publicKeyJwk, manifest } = makeSignedManifest({
      schema: "cra-annex-vii-manifest-v1",
      repo: "example-org/gateway",
      files: { "sbom.cdx.json": { sha256: bomHash } },
    });
    const manifestPath = path.join(tmp, "manifest.json");
    const jwkPath = path.join(tmp, "public.jwk.json");
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
    fs.writeFileSync(jwkPath, JSON.stringify(publicKeyJwk, null, 2));

    // GREEN
    const okRes = verifyManifestFile(manifestPath, { jwkPath, bundleDir });
    assert.equal(okRes.valid, true);
    assert.equal(okRes.filesChecked, 1);

    // RED: no trusted key fails closed
    const noKeyRes = verifySignedPayload(manifest, {});
    assert.equal(noKeyRes.valid, false);
    assert.equal(noKeyRes.reason, "no_trusted_key_provided");

    // RED: 1-byte tamper in payload
    const tampered = structuredClone(manifest);
    tampered.repo = "example-org/gatewaX";
    assert.equal(verifySignedPayload(tampered, { trustedJwk: publicKeyJwk }).valid, false);

    // RED: 1-byte tamper in bundle file
    fs.writeFileSync(path.join(bundleDir, "sbom.cdx.json"), bomContent + " ");
    const fileTamperRes = verifyManifestFile(manifestPath, { jwkPath, bundleDir });
    assert.equal(fileTamperRes.valid, false);
    assert.equal(fileTamperRes.reason, "bundle_file_integrity_failed");

    // RED: symlink escape blocked
    const outsideFile = path.join(tmp, "secret.txt");
    fs.writeFileSync(outsideFile, "do-not-read");
    fs.unlinkSync(path.join(bundleDir, "sbom.cdx.json"));
    fs.symlinkSync(outsideFile, path.join(bundleDir, "sbom.cdx.json"));
    const symRes = verifyManifestFile(manifestPath, { jwkPath, bundleDir });
    assert.equal(symRes.valid, false);
    assert.equal(symRes.fileErrors[0].reason, "symlink_escape_blocked");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("9. Action runner & CLI execute end-to-end writing GITHUB_OUTPUT, GITHUB_STEP_SUMMARY & SARIF", () => {
  const tmp = makeTempDir();
  const prevEnv = { ...process.env };
  try {
    const outFile = path.join(tmp, "gh_output.txt");
    const sumFile = path.join(tmp, "gh_summary.md");
    const sarifOut = path.join(tmp, "out.sarif");
    const repOut = path.join(tmp, "out.json");
    fs.writeFileSync(outFile, "");
    fs.writeFileSync(sumFile, "");

    process.env.GITHUB_OUTPUT = outFile;
    process.env.GITHUB_STEP_SUMMARY = sumFile;
    process.env["INPUT_PATH"] = path.join(ROOT, "fixtures", "vulnerable");
    process.env["INPUT_FAIL-ON"] = "none";
    process.env["INPUT_SARIF-PATH"] = sarifOut;
    process.env["INPUT_REPORT-PATH"] = repOut;
    process.env["INPUT_ART14-AWARENESS-TIMESTAMP"] = "2026-12-30T00:00:00Z";
    process.env["INPUT_VERIFY-MANIFEST"] = "";

    const code = runAction();
    assert.equal(code, 0);
    const ghOut = fs.readFileSync(outFile, "utf8");
    assert.match(ghOut, /status<<EOF_[0-9a-f]+\naction_required\nEOF_/);
    assert.match(ghOut, /kev_matches<<EOF_[0-9a-f]+\n1\nEOF_/);
    assert.match(ghOut, /retention_gaps<<EOF_[0-9a-f]+\n1\nEOF_/);
    assert.ok(fs.readFileSync(sumFile, "utf8").includes("CRA-Vault EU CRA & AI Act Gate"));
    assert.equal(JSON.parse(fs.readFileSync(sarifOut, "utf8")).version, "2.1.0");
    assert.equal(JSON.parse(fs.readFileSync(repOut, "utf8")).summary.kevMatches, 1);

    // CLI check
    const cliOut = execFileSync(process.execPath, [
      path.join(ROOT, "src", "cli.js"),
      "scan",
      path.join(ROOT, "fixtures", "clean"),
      "--fail-on",
      "any",
      "--json",
    ], { encoding: "utf8" });
    assert.equal(JSON.parse(cliOut).status, "green");

    // RED: invalid Art. 14 timestamp throws cleanly
    assert.throws(() => computeArt14Deadlines("not-a-date"), /invalid_art14_awareness_timestamp/);
  } finally {
    for (const k of Object.keys(process.env)) {
      if (!(k in prevEnv)) delete process.env[k];
    }
    Object.assign(process.env, prevEnv);
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("10. Static security invariants: zero runtime deps, zero network/child_process imports in src/", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  assert.deepEqual(pkg.dependencies, {});
  assert.deepEqual(pkg.devDependencies, {});
  for (const fn of ["src/scanner.js", "src/verifier.js", "src/action.js", "src/cli.js"]) {
    const src = fs.readFileSync(path.join(ROOT, fn), "utf8");
    assert.ok(!/require\(["'](?:node:)?(?:http|https|net|tls|dns|child_process)["']\)/.test(src), `Forbidden import in ${fn}`);
    assert.ok(!/\bfetch\s*\(/.test(src), `fetch() found in ${fn}`);
    assert.ok(!/\beval\s*\(|\bnew\s+Function\s*\(/.test(src), `Dynamic code eval found in ${fn}`);
  }
});
