"use strict";

/**
 * Standalone Offline Ed25519 Verifier for `liebreich-attestation-v1` Annex VII Manifests.
 * Zero external dependencies, zero network calls, symlink-escape hardened.
 */

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const ATTESTATION_DOMAIN_PREFIX = "liebreich-attestation-v1";
const EXCLUDED_TOP_LEVEL_KEYS = new Set(["proof", "cached"]);

function b64uEncode(buf) {
  return buf.toString("base64").replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function b64uDecode(text) {
  if (typeof text !== "string" || text.length === 0) throw new Error("empty_base64url");
  if (!/^[A-Za-z0-9_-]+=*$/.test(text)) throw new Error("invalid_base64url_chars");
  const normalized = text.replaceAll("-", "+").replaceAll("_", "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  return Buffer.from(normalized + "=".repeat(padLen), "base64");
}

function canonicalizeValue(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") return value;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("non_finite_number");
    return Object.is(value, -0) || value === 0 ? 0 : value;
  }
  if (Array.isArray(value)) return value.map((item) => canonicalizeValue(item));
  if (typeof value === "object") {
    const out = {};
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (const k of keys) {
      if (value[k] === undefined) continue;
      out[k] = canonicalizeValue(value[k]);
    }
    return out;
  }
  throw new TypeError(`unsupported_canonical_type: ${typeof value}`);
}

function computePayloadSha256(payload) {
  const stripped = {};
  for (const [k, v] of Object.entries(payload)) {
    if (!EXCLUDED_TOP_LEVEL_KEYS.has(k) && v !== undefined) stripped[k] = v;
  }
  const bytes = Buffer.from(JSON.stringify(canonicalizeValue(stripped)), "utf8");
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

function deriveKidFromPublicBytes(rawPubBytes) {
  if (!Buffer.isBuffer(rawPubBytes) || rawPubBytes.length !== 32) {
    throw new Error("invalid_ed25519_public_key_length");
  }
  const x = b64uEncode(rawPubBytes);
  const thumbprintInput = Buffer.from(JSON.stringify({ crv: "Ed25519", kty: "OKP", x }), "utf8");
  const digest = crypto.createHash("sha256").update(thumbprintInput).digest("hex").slice(0, 16);
  return `lb-ed25519-${digest}`;
}

function jwkToPublicKey(jwk) {
  if (!jwk || jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || typeof jwk.x !== "string") {
    throw new Error("unsupported_jwk_key_type");
  }
  const raw = b64uDecode(jwk.x);
  if (raw.length !== 32) throw new Error("invalid_ed25519_public_key_length");
  const publicKey = crypto.createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: b64uEncode(raw) },
    format: "jwk",
  });
  const kid = typeof jwk.kid === "string" && jwk.kid ? jwk.kid : deriveKidFromPublicBytes(raw);
  return { kid, publicKey };
}

function sanitizeBundleEntryName(name) {
  const s = String(name || "").replaceAll("\\", "/");
  if (!s || s.startsWith("/") || s.includes("\0") || /^[A-Za-z]:/.test(s)) {
    throw new Error("unsafe_entry_path");
  }
  const parts = s.split("/");
  for (const p of parts) {
    if (!p || p === "." || p === "..") throw new Error("unsafe_entry_segment");
  }
  return parts.join("/");
}

function verifySignedPayload(signedPayload, opts = {}) {
  if (!signedPayload || typeof signedPayload !== "object" || Array.isArray(signedPayload)) {
    return { valid: false, reason: "invalid_payload_object", kid: null, payloadSha256: null, issuedAtIso: null };
  }
  const proof = signedPayload.proof;
  if (!proof || typeof proof !== "object" || Array.isArray(proof)) {
    return { valid: false, reason: "missing_proof", kid: null, payloadSha256: null, issuedAtIso: null };
  }
  if (proof.alg !== "Ed25519" || proof.spec !== ATTESTATION_DOMAIN_PREFIX) {
    return { valid: false, reason: "unsupported_proof_algorithm_or_spec", kid: proof.kid || null, payloadSha256: null, issuedAtIso: null };
  }
  if (
    typeof proof.kid !== "string" ||
    typeof proof.issuedAtIso !== "string" ||
    typeof proof.payloadSha256 !== "string" ||
    typeof proof.signatureB64u !== "string"
  ) {
    return { valid: false, reason: "incomplete_proof_fields", kid: null, payloadSha256: null, issuedAtIso: null };
  }
  if (!/^[0-9a-f]{64}$/.test(proof.payloadSha256)) {
    return { valid: false, reason: "malformed_payload_sha256", kid: proof.kid, payloadSha256: null, issuedAtIso: proof.issuedAtIso };
  }

  let keyRecord = null;
  if (opts.trustedJwk) {
    try {
      const parsed = jwkToPublicKey(opts.trustedJwk);
      if (parsed.kid !== proof.kid) {
        return { valid: false, reason: "kid_mismatch", kid: proof.kid, payloadSha256: proof.payloadSha256, issuedAtIso: proof.issuedAtIso };
      }
      keyRecord = parsed;
    } catch {
      return { valid: false, reason: "invalid_trusted_jwk", kid: proof.kid, payloadSha256: proof.payloadSha256, issuedAtIso: proof.issuedAtIso };
    }
  } else if (opts.trustedJwks && Array.isArray(opts.trustedJwks.keys)) {
    const match = opts.trustedJwks.keys.find((k) => k && k.kid === proof.kid);
    if (!match) {
      return { valid: false, reason: "unknown_kid", kid: proof.kid, payloadSha256: proof.payloadSha256, issuedAtIso: proof.issuedAtIso };
    }
    try {
      keyRecord = jwkToPublicKey(match);
    } catch {
      return { valid: false, reason: "invalid_jwks_entry", kid: proof.kid, payloadSha256: proof.payloadSha256, issuedAtIso: proof.issuedAtIso };
    }
  } else if (opts.allowEmbeddedKey && proof.publicKeyJwk && typeof proof.publicKeyJwk === "object") {
    try {
      const parsed = jwkToPublicKey(proof.publicKeyJwk);
      if (parsed.kid !== proof.kid) {
        return { valid: false, reason: "embedded_kid_mismatch", kid: proof.kid, payloadSha256: proof.payloadSha256, issuedAtIso: proof.issuedAtIso };
      }
      keyRecord = parsed;
    } catch {
      return { valid: false, reason: "invalid_embedded_jwk", kid: proof.kid, payloadSha256: proof.payloadSha256, issuedAtIso: proof.issuedAtIso };
    }
  } else {
    return { valid: false, reason: "no_trusted_key_provided", kid: proof.kid, payloadSha256: proof.payloadSha256, issuedAtIso: proof.issuedAtIso };
  }

  let actualSha256;
  try {
    actualSha256 = computePayloadSha256(signedPayload);
  } catch {
    return { valid: false, reason: "canonicalization_failed", kid: proof.kid, payloadSha256: null, issuedAtIso: proof.issuedAtIso };
  }

  if (!crypto.timingSafeEqual(Buffer.from(proof.payloadSha256, "hex"), Buffer.from(actualSha256, "hex"))) {
    return { valid: false, reason: "payload_sha256_mismatch", kid: proof.kid, payloadSha256: actualSha256, issuedAtIso: proof.issuedAtIso };
  }

  let sigBytes;
  try {
    sigBytes = b64uDecode(proof.signatureB64u);
  } catch {
    return { valid: false, reason: "invalid_signature_encoding", kid: proof.kid, payloadSha256: actualSha256, issuedAtIso: proof.issuedAtIso };
  }
  if (sigBytes.length !== 64) {
    return { valid: false, reason: "invalid_signature_length", kid: proof.kid, payloadSha256: actualSha256, issuedAtIso: proof.issuedAtIso };
  }

  const signingInput = Buffer.from(
    `${ATTESTATION_DOMAIN_PREFIX}\n${proof.kid}\n${proof.issuedAtIso}\n${actualSha256}`,
    "utf8"
  );
  const ok = crypto.verify(null, signingInput, keyRecord.publicKey, sigBytes);
  if (!ok) {
    return { valid: false, reason: "invalid_ed25519_signature", kid: proof.kid, payloadSha256: actualSha256, issuedAtIso: proof.issuedAtIso };
  }
  return { valid: true, reason: "ok", kid: proof.kid, payloadSha256: actualSha256, issuedAtIso: proof.issuedAtIso };
}

function verifyManifestFile(manifestPath, opts = {}) {
  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(path.resolve(manifestPath), "utf8"));
  } catch (err) {
    return { valid: false, reason: "manifest_read_or_parse_failed", detail: String(err.message), filesChecked: 0, fileErrors: [] };
  }

  const verifyOpts = {};
  try {
    if (opts.jwkPath) verifyOpts.trustedJwk = JSON.parse(fs.readFileSync(path.resolve(opts.jwkPath), "utf8"));
    else if (opts.jwksPath) verifyOpts.trustedJwks = JSON.parse(fs.readFileSync(path.resolve(opts.jwksPath), "utf8"));
    else if (opts.allowEmbeddedKey) verifyOpts.allowEmbeddedKey = true;
  } catch (err) {
    return { valid: false, reason: "key_read_or_parse_failed", detail: String(err.message), filesChecked: 0, fileErrors: [] };
  }

  const sigCheck = verifySignedPayload(manifest, verifyOpts);
  const fileErrors = [];
  let filesChecked = 0;

  if (sigCheck.valid && opts.bundleDir && manifest.files && typeof manifest.files === "object") {
    let realBase;
    try {
      realBase = fs.realpathSync(path.resolve(opts.bundleDir));
    } catch (err) {
      return { valid: false, reason: "bundle_dir_unreadable", detail: String(err.message), filesChecked: 0, fileErrors: [] };
    }
    for (const [entryName, meta] of Object.entries(manifest.files)) {
      let safeName;
      try {
        safeName = sanitizeBundleEntryName(entryName);
      } catch (err) {
        fileErrors.push({ file: entryName, reason: "unsafe_manifest_path", detail: String(err.message) });
        continue;
      }
      const fullPath = path.resolve(realBase, safeName);
      if (!fullPath.startsWith(realBase + path.sep)) {
        fileErrors.push({ file: entryName, reason: "path_escape_blocked" });
        continue;
      }
      if (!fs.existsSync(fullPath)) {
        fileErrors.push({ file: safeName, reason: "missing_file" });
        continue;
      }
      const lstat = fs.lstatSync(fullPath);
      if (lstat.isSymbolicLink()) {
        fileErrors.push({ file: safeName, reason: "symlink_escape_blocked" });
        continue;
      }
      const realFile = fs.realpathSync(fullPath);
      if (!realFile.startsWith(realBase + path.sep)) {
        fileErrors.push({ file: safeName, reason: "symlink_escape_blocked" });
        continue;
      }
      const actualHash = crypto.createHash("sha256").update(fs.readFileSync(realFile)).digest("hex");
      filesChecked += 1;
      if (actualHash !== meta?.sha256) {
        fileErrors.push({ file: safeName, reason: "sha256_mismatch", expected: meta?.sha256, actual: actualHash });
      }
    }
  }

  const valid = sigCheck.valid && fileErrors.length === 0;
  return {
    valid,
    reason: !sigCheck.valid ? sigCheck.reason : fileErrors.length > 0 ? "bundle_file_integrity_failed" : "ok",
    kid: sigCheck.kid,
    payloadSha256: sigCheck.payloadSha256,
    issuedAtIso: sigCheck.issuedAtIso,
    filesChecked,
    fileErrors,
  };
}

module.exports = {
  ATTESTATION_DOMAIN_PREFIX,
  b64uEncode,
  b64uDecode,
  canonicalizeValue,
  computePayloadSha256,
  deriveKidFromPublicBytes,
  jwkToPublicKey,
  verifySignedPayload,
  verifyManifestFile,
};
