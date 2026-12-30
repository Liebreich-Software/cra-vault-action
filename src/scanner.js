"use strict";

/**
 * Zero-egress, zero-dependency EU CRA Annex VII / Art. 14 + CISA KEV / ENISA EUVD
 * + EU AI Act Art. 50 deterministic scanner.
 *
 * Security invariants:
 * - Zero network imports (no http/https/net/tls/dns/fetch/child_process)
 * - 5 MiB per-file ceiling, bounded directory walk (skips symlinks & vendor dirs)
 * - Linear O(n) parsers (no backtracking regexes), XXE/DTD rejection on pom.xml
 * - Private/workspace packages flagged without leaking local paths
 */

const fs = require("node:fs");
const path = require("node:path");

const MAX_FILE_BYTES = 5 * 1024 * 1024;
const MAX_WALK_FILES = 4000;
const MAX_V1_NODES = 50000;
const CRA_RETENTION_REQUIRED_DAYS = 3652; // 10 years (Annex VII / Art. 13(10))
const GH_DEFAULT_RETENTION_DAYS = 90;
const GH_MAX_RETENTION_DAYS = 400;

const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "vendor",
  "target",
  "dist",
  "build",
  ".next",
  ".nuxt",
  "__pycache__",
  ".venv",
  "venv",
]);

const LOCKFILE_NAMES = new Set([
  "package-lock.json",
  "cargo.lock",
  "go.sum",
  "requirements.txt",
  "poetry.lock",
  "composer.lock",
  "pom.xml",
]);

const VERIFIED_ECOSYSTEM_ALIASES = [
  { ecosystem: "npm", match: (n) => n === "next", cves: ["CVE-2025-29927"], label: "Vercel Next.js" },
  {
    ecosystem: "npm",
    match: (n) =>
      n === "react-server-dom-webpack" ||
      n === "react-server-dom-parcel" ||
      n === "react-server-dom-turbopack",
    cves: ["CVE-2025-55182"],
    label: "Meta React Server Components",
  },
  { ecosystem: "npm", match: (n) => n === "systeminformation", cves: ["CVE-2021-21315"], label: "systeminformation (Node.js)" },
  { ecosystem: "npm", match: (n) => n === "jquery", cves: ["CVE-2020-11023"], label: "jQuery" },
  {
    ecosystem: "maven",
    match: (n) => n === "org.apache.logging.log4j:log4j-core",
    cves: ["CVE-2021-44228", "CVE-2021-45046"],
    label: "Apache Log4j2",
  },
  {
    ecosystem: "maven",
    match: (n) => n === "org.apache.struts:struts2-core",
    cves: ["CVE-2016-3081", "CVE-2013-2251", "CVE-2012-0391"],
    label: "Apache Struts 2",
  },
  {
    ecosystem: "maven",
    match: (n) =>
      n === "org.springframework:spring-webmvc" ||
      n === "org.springframework:spring-webflux" ||
      n === "org.springframework:spring-beans",
    cves: ["CVE-2022-22965"],
    label: "Spring Framework",
  },
  {
    ecosystem: "maven",
    match: (n) =>
      n === "org.springframework.cloud:spring-cloud-gateway-server" ||
      n === "org.springframework.cloud:spring-cloud-gateway-webflux",
    cves: ["CVE-2022-22947"],
    label: "Spring Cloud Gateway",
  },
  {
    ecosystem: "maven",
    match: (n) => n === "org.springframework.cloud:spring-cloud-function-context",
    cves: ["CVE-2022-22963"],
    label: "Spring Cloud Function",
  },
  {
    ecosystem: "maven",
    match: (n) =>
      n === "org.apache.tomcat.embed:tomcat-embed-core" ||
      n === "org.apache.tomcat:tomcat-catalina",
    cves: ["CVE-2023-45648", "CVE-2026-34486", "CVE-2025-24813"],
    label: "Apache Tomcat",
  },
  {
    ecosystem: "maven",
    match: (n) =>
      n === "org.apache.activemq:activemq-broker" ||
      n === "org.apache.activemq:activemq-client",
    cves: ["CVE-2026-34197", "CVE-2023-46604"],
    label: "Apache ActiveMQ",
  },
  { ecosystem: "composer", match: (n) => n === "phpunit/phpunit", cves: ["CVE-2017-9841"], label: "PHPUnit" },
  { ecosystem: "pypi", match: (n) => n === "apache-airflow", cves: ["CVE-2020-11978", "CVE-2020-13927"], label: "Apache Airflow" },
  { ecosystem: "pypi", match: (n) => n === "apache-superset", cves: ["CVE-2023-27524"], label: "Apache Superset" },
  { ecosystem: "pypi", match: (n) => n === "pyspark", cves: ["CVE-2022-33891"], label: "Apache Spark" },
  {
    ecosystem: "golang",
    match: (n) => n.startsWith("github.com/grafana/grafana"),
    cves: ["CVE-2025-4123", "CVE-2021-43798", "CVE-2021-39226"],
    label: "Grafana",
  },
  {
    ecosystem: "golang",
    match: (n) => n.startsWith("github.com/minio/minio"),
    cves: ["CVE-2023-28432", "CVE-2023-28434"],
    label: "MinIO",
  },
  { ecosystem: "cargo", match: (n) => n === "openssl-sys", cves: ["CVE-2014-0160"], label: "OpenSSL (linked lib)" },
];

const AI_SDK_PATTERNS = new Set([
  "openai",
  "@anthropic-ai/sdk",
  "anthropic",
  "@google/genai",
  "@google/generative-ai",
  "google-genai",
  "langchain",
  "@langchain/core",
  "@langchain/openai",
  "llamaindex",
  "transformers",
  "diffusers",
  "vllm",
  "ollama",
  "mistralai",
  "@mistralai/mistralai",
  "cohere",
  "cohere-ai",
  "ai",
  "@ai-sdk/openai",
  "@ai-sdk/anthropic",
  "@ai-sdk/google",
  "elevenlabs",
  "replicate",
]);

const STOP_TOKENS = new Set([
  "core", "util", "utils", "common", "client", "server", "cli", "gui", "http", "https",
  "json", "yaml", "xml", "test", "tests", "types", "type", "config", "loader", "parser",
  "helper", "helpers", "plugin", "plugins", "module", "node", "web", "app", "api", "sdk",
  "lib", "libs", "mail", "auth", "cache", "store", "index", "proxy", "router", "logger",
  "stream", "crypto", "buffer", "error", "event", "events", "queue", "data", "base", "form",
  "view", "page", "site", "code", "file", "files", "path", "time", "date", "text", "link",
  "list", "grid", "menu", "tool", "tools", "build", "sync", "async", "task", "tasks",
  "react", "package", "system", "library", "framework", "gateway", "cloud", "runtime",
  "engine", "platform", "service", "services", "manager", "driver", "connector", "adapter",
  "middleware", "worker", "console", "studio", "portal", "agent", "control", "security",
  "access", "remote", "support", "enterprise", "community", "edition", "windows", "linux",
  "android", "apple", "oracle", "google", "microsoft", "adobe", "cisco", "apache", "vmware",
  "python", "golang", "cargo", "maven", "composer", "docker", "kubernetes",
]);

function normPep503(name) {
  return String(name || "").trim().toLowerCase().replace(/[-_.]+/g, "-");
}

function isPrivateRef(name, ref) {
  const n = String(name || "").toLowerCase();
  const r = String(ref || "").toLowerCase();
  if (n.startsWith("@internal/") || n.startsWith("@private/")) return true;
  if (r.startsWith("file:") || r.startsWith("link:") || r.startsWith("workspace:") || r.startsWith("git+ssh:")) {
    return true;
  }
  return false;
}

function loadKevSnapshot(snapshotPath) {
  const resolved = snapshotPath || path.join(__dirname, "..", "data", "offline_kev_euvd_snapshot.json");
  const raw = JSON.parse(fs.readFileSync(resolved, "utf8"));
  if (!raw || typeof raw !== "object" || !raw.cves || typeof raw.cves !== "object") {
    throw new Error("Invalid KEV/EUVD snapshot: missing cves map");
  }
  const aliasCves = new Set(VERIFIED_ECOSYSTEM_ALIASES.flatMap((a) => a.cves));
  const exactProductMap = new Map();
  let count = 0;
  let euvdCount = 0;
  for (const [cveId, meta] of Object.entries(raw.cves)) {
    if (!meta || typeof meta !== "object") continue;
    count += 1;
    if (meta.euvd) euvdCount += 1;
    if (aliasCves.has(cveId)) continue;
    const prod = String(meta.p || "").toLowerCase().trim();
    if (/^[a-z0-9][a-z0-9_-]{5,}$/.test(prod) && !STOP_TOKENS.has(prod)) {
      if (!exactProductMap.has(prod)) exactProductMap.set(prod, []);
      exactProductMap.get(prod).push({ cve: cveId, meta });
    }
  }
  return {
    catalogVersion: String(raw.catalogVersion || "unknown"),
    dateReleased: String(raw.dateReleased || ""),
    count,
    euvdCount,
    cves: raw.cves,
    exactProductMap,
  };
}

function parsePackageLock(relPath, content) {
  const data = JSON.parse(content);
  const components = [];
  const seen = new Set();
  if (data && typeof data.packages === "object" && data.packages !== null) {
    for (const [pkgPath, meta] of Object.entries(data.packages)) {
      if (!pkgPath || !meta || typeof meta !== "object") continue;
      const idx = pkgPath.lastIndexOf("node_modules/");
      const name = meta.name || (idx >= 0 ? pkgPath.slice(idx + "node_modules/".length) : pkgPath);
      const version = String(meta.version || "");
      if (!name || !version) continue;
      const key = `${name}@${version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      components.push({
        ecosystem: "npm",
        name,
        version,
        file: relPath,
        line: 1,
        private: isPrivateRef(name, meta.resolved || ""),
        license: typeof meta.license === "string" ? meta.license : "",
      });
    }
  } else if (data && typeof data.dependencies === "object" && data.dependencies !== null) {
    const stack = [data.dependencies];
    let visited = 0;
    while (stack.length > 0 && visited < MAX_V1_NODES) {
      const deps = stack.pop();
      for (const [name, meta] of Object.entries(deps)) {
        visited += 1;
        if (visited > MAX_V1_NODES) break;
        if (!meta || typeof meta !== "object") continue;
        const version = String(meta.version || "");
        const key = `${name}@${version}`;
        if (version && !seen.has(key)) {
          seen.add(key);
          components.push({
            ecosystem: "npm",
            name,
            version,
            file: relPath,
            line: 1,
            private: isPrivateRef(name, meta.resolved || ""),
            license: "",
          });
        }
        if (meta.dependencies && typeof meta.dependencies === "object") {
          stack.push(meta.dependencies);
        }
      }
    }
  }
  return components;
}

function parseTomlPackages(relPath, content, ecosystem) {
  const lines = content.split(/\r?\n/);
  const components = [];
  let inPkg = false;
  let cur = null;
  const flush = () => {
    if (cur && cur.name && cur.version) {
      components.push({
        ecosystem,
        name: ecosystem === "pypi" ? normPep503(cur.name) : cur.name,
        version: cur.version,
        file: relPath,
        line: cur.line,
        private: isPrivateRef(cur.name, cur.source || ""),
        license: "",
      });
    }
    cur = null;
  };
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (trimmed === "[[package]]") {
      flush();
      inPkg = true;
      cur = { name: "", version: "", source: "", line: i + 1 };
      continue;
    }
    if (trimmed.startsWith("[") && trimmed !== "[[package]]") {
      flush();
      inPkg = false;
      continue;
    }
    if (!inPkg || !cur) continue;
    const eq = trimmed.indexOf("=");
    if (eq <= 0) continue;
    const k = trimmed.slice(0, eq).trim();
    let v = trimmed.slice(eq + 1).trim();
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
      v = v.slice(1, -1);
    }
    if (k === "name") cur.name = v;
    else if (k === "version") cur.version = v;
    else if (k === "source") cur.source = v;
  }
  flush();
  return components;
}

function parseGoSum(relPath, content) {
  const lines = content.split(/\r?\n/);
  const components = [];
  const seen = new Set();
  for (let i = 0; i < lines.length; i += 1) {
    const parts = lines[i].trim().split(/\s+/);
    if (parts.length < 3) continue;
    const name = parts[0];
    const version = parts[1].endsWith("/go.mod") ? parts[1].slice(0, -7) : parts[1];
    const key = `${name}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    components.push({
      ecosystem: "golang",
      name,
      version,
      file: relPath,
      line: i + 1,
      private: isPrivateRef(name, ""),
      license: "",
    });
  }
  return components;
}

function parseRequirementsTxt(relPath, content) {
  const lines = content.split(/\r?\n/);
  const components = [];
  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i].trim();
    if (!line || line.startsWith("#") || line.startsWith("-")) continue;
    const hashIdx = line.indexOf(" #");
    if (hashIdx >= 0) line = line.slice(0, hashIdx).trim();
    const semiIdx = line.indexOf(";");
    if (semiIdx >= 0) line = line.slice(0, semiIdx).trim();
    const m = /^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=|>|<)?\s*([^\s,]+)?/.exec(line);
    if (!m) continue;
    components.push({
      ecosystem: "pypi",
      name: normPep503(m[1]),
      version: m[2] || "unpinned",
      file: relPath,
      line: i + 1,
      private: isPrivateRef(m[1], line),
      license: "",
    });
  }
  return components;
}

function parseComposerLock(relPath, content) {
  const data = JSON.parse(content);
  const components = [];
  for (const key of ["packages", "packages-dev"]) {
    const arr = Array.isArray(data[key]) ? data[key] : [];
    for (const item of arr) {
      if (!item || typeof item.name !== "string") continue;
      components.push({
        ecosystem: "composer",
        name: item.name.toLowerCase(),
        version: String(item.version || ""),
        file: relPath,
        line: 1,
        private: isPrivateRef(item.name, item.source?.url || ""),
        license: Array.isArray(item.license) ? item.license.join(" OR ") : "",
      });
    }
  }
  return components;
}

function extractXmlTagLinear(block, tag) {
  const open = `<${tag}>`;
  const close = `</${tag}>`;
  const s = block.indexOf(open);
  if (s < 0) return "";
  const e = block.indexOf(close, s + open.length);
  if (e < 0) return "";
  return block.slice(s + open.length, e).trim();
}

function stripXmlCommentsLinear(xml) {
  let out = "";
  let pos = 0;
  while (pos < xml.length) {
    const start = xml.indexOf("<!--", pos);
    if (start < 0) {
      out += xml.slice(pos);
      break;
    }
    out += xml.slice(pos, start);
    const end = xml.indexOf("-->", start + 4);
    if (end < 0) break;
    pos = end + 3;
  }
  return out;
}

function parsePomXml(relPath, content) {
  if (/<!\s*(?:DOCTYPE|ENTITY)\b/i.test(content)) {
    throw new Error(`xxe_dtd_rejected: ${relPath}`);
  }
  const clean = stripXmlCommentsLinear(content);
  const props = new Map();
  const pStart = clean.indexOf("<properties>");
  const pEnd = pStart >= 0 ? clean.indexOf("</properties>", pStart) : -1;
  if (pStart >= 0 && pEnd > pStart) {
    const pBlock = clean.slice(pStart + 12, pEnd);
    let idx = 0;
    while (idx < pBlock.length) {
      const lt = pBlock.indexOf("<", idx);
      if (lt < 0) break;
      const gt = pBlock.indexOf(">", lt + 1);
      if (gt < 0) break;
      const tag = pBlock.slice(lt + 1, gt).trim();
      if (!tag || tag.startsWith("/") || tag.endsWith("/")) {
        idx = gt + 1;
        continue;
      }
      const closeTag = `</${tag}>`;
      const endTag = pBlock.indexOf(closeTag, gt + 1);
      if (endTag < 0) {
        idx = gt + 1;
        continue;
      }
      props.set(tag, pBlock.slice(gt + 1, endTag).trim());
      idx = endTag + closeTag.length;
    }
  }
  const components = [];
  let cursor = 0;
  while (cursor < clean.length) {
    const dStart = clean.indexOf("<dependency>", cursor);
    if (dStart < 0) break;
    const dEnd = clean.indexOf("</dependency>", dStart + 12);
    if (dEnd < 0) break;
    const block = clean.slice(dStart + 12, dEnd);
    const groupId = extractXmlTagLinear(block, "groupId");
    const artifactId = extractXmlTagLinear(block, "artifactId");
    let version = extractXmlTagLinear(block, "version");
    if (version.startsWith("${") && version.endsWith("}")) {
      const key = version.slice(2, -1).trim();
      if (props.has(key)) version = props.get(key);
    }
    if (groupId && artifactId) {
      components.push({
        ecosystem: "maven",
        name: `${groupId}:${artifactId}`.toLowerCase(),
        version: version || "managed",
        file: relPath,
        line: 1,
        private: isPrivateRef(`${groupId}:${artifactId}`, ""),
        license: "",
      });
    }
    cursor = dEnd + 13;
  }
  return components;
}

function ecosystemFromPurl(purl) {
  const m = /^pkg:([a-z0-9.+-]+)\//i.exec(String(purl || ""));
  if (!m) return "unknown";
  const t = m[1].toLowerCase();
  if (t === "golang" || t === "go") return "golang";
  return t;
}

function parseSbomJson(relPath, content) {
  const data = JSON.parse(content);
  const components = [];
  const explicitCves = [];
  if (data && data.bomFormat === "CycloneDX" && Array.isArray(data.components)) {
    for (const c of data.components) {
      if (!c || typeof c.name !== "string") continue;
      const eco = ecosystemFromPurl(c.purl);
      const name = c.group && eco === "maven" ? `${c.group}:${c.name}`.toLowerCase() : c.name.toLowerCase();
      components.push({
        ecosystem: eco,
        name,
        version: String(c.version || ""),
        file: relPath,
        line: 1,
        private: isPrivateRef(name, c.purl || ""),
        license: "",
      });
    }
    if (Array.isArray(data.vulnerabilities)) {
      for (const v of data.vulnerabilities) {
        if (v && typeof v.id === "string" && /^CVE-\d{4}-\d{4,}$/i.test(v.id)) {
          explicitCves.push({ cve: v.id.toUpperCase(), file: relPath });
        }
      }
    }
  } else if (data && typeof data.spdxVersion === "string" && Array.isArray(data.packages)) {
    for (const p of data.packages) {
      if (!p || typeof p.name !== "string") continue;
      let eco = "unknown";
      if (Array.isArray(p.externalRefs)) {
        const purlRef = p.externalRefs.find((r) => r && r.referenceType === "purl");
        if (purlRef) eco = ecosystemFromPurl(purlRef.referenceLocator);
      }
      components.push({
        ecosystem: eco,
        name: p.name.toLowerCase(),
        version: String(p.versionInfo || ""),
        file: relPath,
        line: 1,
        private: isPrivateRef(p.name, ""),
        license: String(p.licenseConcluded || p.licenseDeclared || ""),
      });
    }
  }
  return { components, explicitCves };
}

function scanWorkflowRetention(relPath, content) {
  const lines = content.split(/\r?\n/);
  const gaps = [];
  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (trimmed.startsWith("#")) continue;
    if (!/\buses\s*:\s*['"]?actions\/upload-artifact@/i.test(trimmed)) continue;

    const stepIndent = raw.search(/\S/);
    let retentionDays = null;
    let retentionLine = i + 1;
    let inWith = false;
    let withIndent = -1;

    for (let j = i + 1; j < Math.min(lines.length, i + 40); j += 1) {
      const nextRaw = lines[j];
      const nextTrim = nextRaw.trim();
      if (!nextTrim || nextTrim.startsWith("#")) continue;
      const nextIndent = nextRaw.search(/\S/);
      if (nextIndent <= stepIndent && (nextTrim.startsWith("- ") || /^[A-Za-z0-9_-]+\s*:/.test(nextTrim))) {
        break;
      }
      if (/^with\s*:\s*$/.test(nextTrim)) {
        inWith = true;
        withIndent = nextIndent;
        continue;
      }
      if (inWith && nextIndent <= withIndent) {
        inWith = false;
      }
      if (inWith) {
        const rm = /^retention-days\s*:\s*['"]?(\d+)['"]?/.exec(nextTrim);
        if (rm) {
          retentionDays = Number.parseInt(rm[1], 10);
          retentionLine = j + 1;
          break;
        }
      }
    }

    const effectiveDays = retentionDays === null ? GH_DEFAULT_RETENTION_DAYS : retentionDays;
    if (effectiveDays < CRA_RETENTION_REQUIRED_DAYS) {
      const gapDays = CRA_RETENTION_REQUIRED_DAYS - effectiveDays;
      gaps.push({
        file: relPath,
        line: retentionLine,
        configuredDays: retentionDays,
        effectiveDays,
        requiredDays: CRA_RETENTION_REQUIRED_DAYS,
        gapDays,
        exceedsGithubPlatformCap: true,
        message:
          retentionDays === null
            ? `actions/upload-artifact omits retention-days (GitHub default 90d vs EU CRA Annex VII 10-year / 3,652d requirement — ${gapDays}-day compliance gap; GitHub Actions hard cap is ${GH_MAX_RETENTION_DAYS}d).`
            : `actions/upload-artifact retention-days is ${effectiveDays}d vs EU CRA Annex VII 10-year / 3,652d requirement (${gapDays}-day gap; GitHub Actions hard cap is ${GH_MAX_RETENTION_DAYS}d).`,
      });
    }
  }
  return gaps;
}

function computeArt14Deadlines(awarenessIso) {
  if (!awarenessIso) return null;
  const ms = Date.parse(awarenessIso);
  if (!Number.isFinite(ms)) {
    throw new Error(`invalid_art14_awareness_timestamp: ${awarenessIso}`);
  }
  const H = 3600 * 1000;
  const D = 24 * H;
  return {
    awarenessUtc: new Date(ms).toISOString(),
    earlyWarning24hUtc: new Date(ms + 24 * H).toISOString(),
    notification72hUtc: new Date(ms + 72 * H).toISOString(),
    finalReport14dUtc: new Date(ms + 14 * D).toISOString(),
    enisaSrpNote: "ENISA Single Reporting Platform requires manual EU Login + MFA submission (no public API as of Dec 2026).",
  };
}

function walkRepo(rootDir) {
  const realRoot = fs.realpathSync(rootDir);
  const discovered = {
    lockfiles: [],
    sboms: [],
    workflows: [],
    hasSecurityPolicy: false,
    securityPolicyFiles: [],
    hasAiDisclosure: false,
    aiDisclosureFiles: [],
    skippedOversized: [],
  };
  let visited = 0;

  function recurse(curDir, relPrefix) {
    if (visited >= MAX_WALK_FILES) return;
    let entries;
    try {
      entries = fs.readdirSync(curDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    for (const ent of entries) {
      if (visited >= MAX_WALK_FILES) break;
      if (ent.isSymbolicLink()) continue;
      const full = path.join(curDir, ent.name);
      const rel = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
      if (ent.isDirectory()) {
        if (SKIP_DIRS.has(ent.name)) continue;
        recurse(full, rel);
        continue;
      }
      if (!ent.isFile()) continue;
      visited += 1;

      const lower = ent.name.toLowerCase();
      const relLower = rel.toLowerCase();
      if (relLower === "security.md" || relLower === ".github/security.md" || relLower === ".well-known/security.txt") {
        discovered.hasSecurityPolicy = true;
        discovered.securityPolicyFiles.push(rel);
      }
      if (lower === "ai_disclosure.json") {
        discovered.hasAiDisclosure = true;
        discovered.aiDisclosureFiles.push(rel);
      }

      const isWorkflow =
        relLower.startsWith(".github/workflows/") &&
        (lower.endsWith(".yml") || lower.endsWith(".yaml"));
      const isLockfile = LOCKFILE_NAMES.has(lower);
      const isSbom =
        lower.endsWith(".cdx.json") ||
        lower.endsWith(".spdx.json") ||
        lower === "bom.json" ||
        lower === "sbom.json";

      if (!isWorkflow && !isLockfile && !isSbom) continue;

      let st;
      try {
        st = fs.statSync(full);
      } catch {
        continue;
      }
      if (st.size > MAX_FILE_BYTES) {
        discovered.skippedOversized.push({ file: rel, bytes: st.size });
        continue;
      }
      if (isWorkflow) discovered.workflows.push({ full, rel });
      else if (isLockfile) discovered.lockfiles.push({ full, rel, lower });
      else if (isSbom) discovered.sboms.push({ full, rel });
    }
  }

  recurse(realRoot, "");
  return discovered;
}

function scanWorkspace(rootDir, opts = {}) {
  const index = opts.index || loadKevSnapshot(opts.snapshotPath);
  const includeProductWatch = Boolean(opts.includeProductWatch);
  const discovered = walkRepo(rootDir);

  const components = [];
  const parseErrors = [];
  const explicitCves = [];

  for (const lf of discovered.lockfiles) {
    try {
      const content = fs.readFileSync(lf.full, "utf8");
      if (lf.lower === "package-lock.json") components.push(...parsePackageLock(lf.rel, content));
      else if (lf.lower === "cargo.lock") components.push(...parseTomlPackages(lf.rel, content, "cargo"));
      else if (lf.lower === "poetry.lock") components.push(...parseTomlPackages(lf.rel, content, "pypi"));
      else if (lf.lower === "go.sum") components.push(...parseGoSum(lf.rel, content));
      else if (lf.lower === "requirements.txt") components.push(...parseRequirementsTxt(lf.rel, content));
      else if (lf.lower === "composer.lock") components.push(...parseComposerLock(lf.rel, content));
      else if (lf.lower === "pom.xml") components.push(...parsePomXml(lf.rel, content));
    } catch (err) {
      parseErrors.push({ file: lf.rel, error: String(err.message || err) });
    }
  }

  for (const sb of discovered.sboms) {
    try {
      const content = fs.readFileSync(sb.full, "utf8");
      const res = parseSbomJson(sb.rel, content);
      components.push(...res.components);
      explicitCves.push(...res.explicitCves);
    } catch (err) {
      parseErrors.push({ file: sb.rel, error: String(err.message || err) });
    }
  }

  const retentionGaps = [];
  for (const wf of discovered.workflows) {
    try {
      const content = fs.readFileSync(wf.full, "utf8");
      retentionGaps.push(...scanWorkflowRetention(wf.rel, content));
    } catch (err) {
      parseErrors.push({ file: wf.rel, error: String(err.message || err) });
    }
  }

  // Match KEV/EUVD + AI SDKs
  const kevMatches = [];
  const seenKev = new Set();
  const aiSdks = [];
  const seenAi = new Set();

  for (const cveRef of explicitCves) {
    const meta = index.cves[cveRef.cve];
    if (!meta) continue;
    const k = `explicit:${cveRef.cve}:${cveRef.file}`;
    if (seenKev.has(k)) continue;
    seenKev.add(k);
    kevMatches.push({
      cve: cveRef.cve,
      euvd: meta.euvd || null,
      confidence: "exact_cve",
      art14Trigger: true,
      component: "SBOM vulnerability entry",
      version: "",
      ecosystem: "sbom",
      file: cveRef.file,
      line: 1,
      vendor: meta.v || "",
      product: meta.p || "",
      ransomware: meta.r === "Known",
      note: "Exact CVE ID present in SBOM matches CISA KEV catalog.",
    });
  }

  for (const comp of components) {
    const nameLower = String(comp.name || "").toLowerCase();
    if (AI_SDK_PATTERNS.has(nameLower) && !seenAi.has(`${nameLower}@${comp.file}`)) {
      seenAi.add(`${nameLower}@${comp.file}`);
      aiSdks.push({ name: comp.name, version: comp.version, ecosystem: comp.ecosystem, file: comp.file, line: comp.line });
    }

    for (const alias of VERIFIED_ECOSYSTEM_ALIASES) {
      if (comp.ecosystem !== "unknown" && comp.ecosystem !== alias.ecosystem) continue;
      if (!alias.match(nameLower)) continue;
      for (const cveId of alias.cves) {
        const meta = index.cves[cveId];
        if (!meta) continue;
        const dedupeKey = `${cveId}:${comp.file}:${nameLower}@${comp.version}`;
        if (seenKev.has(dedupeKey)) continue;
        seenKev.add(dedupeKey);
        kevMatches.push({
          cve: cveId,
          euvd: meta.euvd || null,
          confidence: "exact_alias_verify_version",
          art14Trigger: false,
          component: comp.name,
          version: comp.version,
          ecosystem: comp.ecosystem,
          file: comp.file,
          line: comp.line || 1,
          vendor: meta.v || alias.label,
          product: meta.p || alias.label,
          ransomware: meta.r === "Known",
          note: "Offline KEV catalog stores vendor/product metadata (not SemVer ranges) — verify pinned version.",
        });
      }
    }

    if (includeProductWatch && /^[a-z0-9][a-z0-9_-]{5,}$/.test(nameLower)) {
      const watchHits = index.exactProductMap.get(nameLower);
      if (watchHits) {
        for (const h of watchHits) {
          const dedupeKey = `watch:${h.cve}:${comp.file}:${nameLower}@${comp.version}`;
          if (seenKev.has(dedupeKey)) continue;
          seenKev.add(dedupeKey);
          kevMatches.push({
            cve: h.cve,
            euvd: h.meta.euvd || null,
            confidence: "product_token_watch",
            art14Trigger: false,
            component: comp.name,
            version: comp.version,
            ecosystem: comp.ecosystem,
            file: comp.file,
            line: comp.line || 1,
            vendor: h.meta.v || "",
            product: h.meta.p || "",
            ransomware: h.meta.r === "Known",
            note: "Informational single-token product name match — verify relevance and pinned version.",
          });
        }
      }
    }
  }

  const aiDisclosureGap = aiSdks.length > 0 && !discovered.hasAiDisclosure;
  const art14Deadlines = computeArt14Deadlines(opts.art14AwarenessTimestamp || "");

  let status = "green";
  if (kevMatches.some((m) => m.confidence !== "product_token_watch") || parseErrors.length > 0) {
    status = "action_required";
  } else if (retentionGaps.length > 0 || aiDisclosureGap || !discovered.hasSecurityPolicy) {
    status = "advisory";
  }

  return {
    schema: "cra-vault-action-report-v1",
    catalogVersion: index.catalogVersion,
    catalogDateReleased: index.dateReleased,
    catalogKevCount: index.count,
    catalogEuvdCount: index.euvdCount,
    status,
    summary: {
      lockfilesScanned: discovered.lockfiles.length,
      sbomsScanned: discovered.sboms.length,
      workflowsScanned: discovered.workflows.length,
      packagesCount: components.length,
      privatePackagesRedacted: components.filter((c) => c.private).length,
      kevMatches: kevMatches.length,
      retentionGaps: retentionGaps.length,
      aiSdksFound: aiSdks.length,
      aiDisclosurePresent: discovered.hasAiDisclosure,
      aiDisclosureGap,
      securityPolicyPresent: discovered.hasSecurityPolicy,
      parseErrors: parseErrors.length,
    },
    kevMatches,
    retentionGaps,
    aiSdks,
    securityPolicyFiles: discovered.securityPolicyFiles,
    aiDisclosureFiles: discovered.aiDisclosureFiles,
    art14Deadlines,
    parseErrors,
    skippedOversized: discovered.skippedOversized,
    disclaimer:
      "Deterministic technical software check only. Not legal advice (§ 2 RDG), not a Conformity Assessment / Notified Body under EU Regulation 2024/2847 (CRA). Non-commercial OSS maintainers are exempt under EU CRA Art. 2(5) / Recital 18.",
  };
}

function toSarif(report) {
  const rules = [
    {
      id: "CRA-KEV-MATCH",
      shortDescription: { text: "Dependency matches offline CISA KEV / ENISA EUVD catalog (verify pinned version)" },
      defaultConfiguration: { level: "warning" },
    },
    {
      id: "CRA-ANNEX-VII-RETENTION-GAP",
      shortDescription: { text: "GitHub Actions artifact retention below EU CRA Annex VII 10-year (3,652-day) requirement" },
      defaultConfiguration: { level: "warning" },
    },
    {
      id: "AI-ACT-ART50-DISCLOSURE-MISSING",
      shortDescription: { text: "AI SDK detected without machine-readable AI_DISCLOSURE.json (EU AI Act Art. 50)" },
      defaultConfiguration: { level: "note" },
    },
    {
      id: "CRA-PARSE-ERROR",
      shortDescription: { text: "Lockfile or SBOM rejected or failed to parse safely (e.g., XXE/DTD blocked)" },
      defaultConfiguration: { level: "error" },
    },
  ];

  const results = [];
  for (const m of report.kevMatches) {
    const euvdPart = m.euvd ? ` / ${m.euvd}` : "";
    results.push({
      ruleId: "CRA-KEV-MATCH",
      level: m.confidence === "exact_cve" ? "error" : m.confidence === "product_token_watch" ? "note" : "warning",
      message: {
        text: `${m.cve}${euvdPart} (${m.confidence}) on ${m.component}${m.version ? "@" + m.version : ""}. ${m.note}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: m.file },
            region: { startLine: Math.max(1, m.line || 1) },
          },
        },
      ],
    });
  }
  for (const g of report.retentionGaps) {
    results.push({
      ruleId: "CRA-ANNEX-VII-RETENTION-GAP",
      level: "warning",
      message: { text: g.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: g.file },
            region: { startLine: Math.max(1, g.line || 1) },
          },
        },
      ],
    });
  }
  if (report.summary.aiDisclosureGap && report.aiSdks.length > 0) {
    const first = report.aiSdks[0];
    results.push({
      ruleId: "AI-ACT-ART50-DISCLOSURE-MISSING",
      level: "note",
      message: {
        text: `AI SDK (${report.aiSdks.map((a) => a.name).join(", ")}) detected without AI_DISCLOSURE.json. EU AI Act Art. 50 transparency rules are live since 2026-08-02 (Digital Omnibus Reg. (EU) 2026/1744 delays Annex III high-risk to 2027-12-02).`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: first.file },
            region: { startLine: Math.max(1, first.line || 1) },
          },
        },
      ],
    });
  }
  for (const pe of report.parseErrors) {
    results.push({
      ruleId: "CRA-PARSE-ERROR",
      level: "error",
      message: { text: `Parser rejected ${pe.file}: ${pe.error}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: pe.file },
            region: { startLine: 1 },
          },
        },
      ],
    });
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "CRA-Vault Action (Liebreich Software)",
            version: "1.0.0",
            informationUri: "https://github.com/Liebreich-Software/cra-vault-action",
            rules,
          },
        },
        results,
      },
    ],
  };
}

function escapeMd(val) {
  return String(val ?? "")
    .replaceAll("\\", "\\\\")
    .replaceAll("|", "\\|")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replace(/[\r\n]+/g, " ");
}

function renderJobSummary(report) {
  const s = report.summary;
  const lines = [
    `## CRA-Vault EU CRA & AI Act Gate — \`${escapeMd(report.status.toUpperCase())}\``,
    "",
    `> Offline catalog: **${escapeMd(report.catalogVersion)}** (${s.packagesCount} packages · ${report.catalogKevCount} CISA KEV CVEs · ${report.catalogEuvdCount} ENISA EUVD cross-maps · **0 bytes egress**)`,
    "",
    "| Check | Result |",
    "|---|---|",
    `| Lockfiles / SBOMs scanned | ${s.lockfilesScanned} lockfile(s), ${s.sbomsScanned} SBOM(s) (${s.packagesCount} packages) |`,
    `| CISA KEV / ENISA EUVD matches | **${s.kevMatches}** |`,
    `| GitHub Actions 90d vs 3,652d retention gaps | **${s.retentionGaps}** |`,
    `| Security policy (\`SECURITY.md\` / \`security.txt\`) | ${s.securityPolicyPresent ? "Present" : "Missing"} |`,
    `| EU AI Act Art. 50 SDKs / \`AI_DISCLOSURE.json\` | ${s.aiSdksFound} SDK(s) · Disclosure: ${s.aiDisclosurePresent ? "Present" : s.aiSdksFound > 0 ? "Missing" : "N/A"} |`,
    "",
  ];

  if (report.kevMatches.length > 0) {
    lines.push("### Offline CISA KEV / ENISA EUVD Matches", "", "| CVE | EUVD | Package | Confidence | File |", "|---|---|---|---|---|");
    for (const m of report.kevMatches.slice(0, 25)) {
      lines.push(
        `| \`${escapeMd(m.cve)}\` | ${m.euvd ? `\`${escapeMd(m.euvd)}\`` : "—"} | \`${escapeMd(m.component)}${m.version ? "@" + escapeMd(m.version) : ""}\` | \`${escapeMd(m.confidence)}\` | \`${escapeMd(m.file)}:${m.line || 1}\` |`
      );
    }
    lines.push("");
  }

  if (report.retentionGaps.length > 0) {
    lines.push("### GitHub Actions Retention Gap (90d Default / 400d Cap vs 3,652d EU CRA Annex VII)", "", "| Workflow | Line | Effective | Gap |", "|---|---:|---:|---:|");
    for (const g of report.retentionGaps.slice(0, 25)) {
      lines.push(`| \`${escapeMd(g.file)}\` | ${g.line} | ${g.effectiveDays}d | **-${g.gapDays}d** |`);
    }
    lines.push("");
  }

  if (report.art14Deadlines) {
    const d = report.art14Deadlines;
    lines.push(
      "### EU CRA Art. 14 Statutory Reporting Deadlines",
      "",
      `- **Awareness (UTC):** \`${escapeMd(d.awarenessUtc)}\``,
      `- **24h Early Warning:** \`${escapeMd(d.earlyWarning24hUtc)}\``,
      `- **72h Vulnerability Notification:** \`${escapeMd(d.notification72hUtc)}\``,
      `- **14d Final Report:** \`${escapeMd(d.finalReport14dUtc)}\``,
      `- *${escapeMd(d.enisaSrpNote)}*`,
      ""
    );
  }

  lines.push(
    "---",
    "**Need 10-Year Immutable WORM Annex VII Archiving + Ed25519 Signed Audit ZIPs?**",
    "- **CRA-Vault GitHub App** (GitHub Marketplace billing on your corporate GitHub invoice — `$0 / $149 / $249 / $499/mo`, 30-day export-on-cancel guarantee): https://liebreichsoftware.com/apps/cra-vault-github/",
    "- **VS Code / Cursor Offline Guard** (free forever local core, `<200 ms`): https://liebreichsoftware.com/apps/sbom-cra-guard/",
    "",
    `*${escapeMd(report.disclaimer)}*`,
    ""
  );
  return lines.join("\n");
}

module.exports = {
  MAX_FILE_BYTES,
  CRA_RETENTION_REQUIRED_DAYS,
  GH_DEFAULT_RETENTION_DAYS,
  GH_MAX_RETENTION_DAYS,
  VERIFIED_ECOSYSTEM_ALIASES,
  loadKevSnapshot,
  parsePackageLock,
  parsePomXml,
  scanWorkflowRetention,
  computeArt14Deadlines,
  scanWorkspace,
  toSarif,
  renderJobSummary,
};
