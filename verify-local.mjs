#!/usr/bin/env node
/**
 * verify-local.mjs — Vérificateur public autonome RepoVerify (I10 + I11 Proof-of-Use · C-34)
 * 100 % Natif Node.js ESM (node:fs, node:path, node:crypto), zéro dépendance NPM, zéro requête réseau.
 *
 * Usage :
 *   node verify-local.mjs <chemin-lockfile> [--repo=owner/name] [--json]
 *   node verify-local.mjs --verify-receipt='<json>'
 */
import { readFileSync } from 'node:fs';
import { basename } from 'node:path';
import { createHash } from 'node:crypto';

const PEP440 = /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?(?:[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?dev[-_.]?(\d*))?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$/i;
const SEMVER = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const GOVERSION = /^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+incompatible)?$|^v\d+\.\d+\.\d+-\d{14}-[0-9a-f]{12}(?:\+incompatible)?$/;
const LOOSE = /^[0-9][0-9A-Za-z._+-]*$/;

const VERSION_FAMILY = {
  'uv.lock': PEP440, 'poetry.lock': PEP440, 'pdm.lock': PEP440,
  'requirements.txt': PEP440, 'constraints.txt': PEP440,
  'package-lock.json': SEMVER, 'npm-shrinkwrap.json': SEMVER,
  'pnpm-lock.yaml': SEMVER, 'yarn.lock': SEMVER,
  'Cargo.lock': SEMVER, 'go.sum': GOVERSION,
  'Gemfile.lock': LOOSE, 'composer.lock': LOOSE, 'gradle.lockfile': LOOSE, 'mix.lock': LOOSE
};
const ECOSYSTEM = {
  'uv.lock': 'PyPI', 'poetry.lock': 'PyPI', 'pdm.lock': 'PyPI',
  'requirements.txt': 'PyPI', 'constraints.txt': 'PyPI',
  'package-lock.json': 'npm', 'npm-shrinkwrap.json': 'npm',
  'pnpm-lock.yaml': 'npm', 'yarn.lock': 'npm',
  'Cargo.lock': 'crates.io', 'go.sum': 'Go',
  'Gemfile.lock': 'RubyGems', 'composer.lock': 'Packagist',
  'gradle.lockfile': 'Maven', 'mix.lock': 'Hex'
};
const UNPARSEABLE = new Set(['bun.lockb', 'bun.lock.binary']);

function splitTomlPackages(text) {
  const out = []; let cur = null;
  for (const line of text.split(/\r?\n/)) {
    if (/^[ \t]*\[\[package\]\][ \t]*$/.test(line)) { if (cur) out.push(cur.join("\n")); cur = [line]; }
    else if (cur) cur.push(line);
  }
  if (cur) out.push(cur.join("\n"));
  return out;
}

function readTomlLock(text, format) {
  const blocks = splitTomlPackages(text);
  const raw = (text.match(/^[ \t]*\[\[package\]\][ \t]*$/gm) || []).length;
  const entries = blocks.map(b => {
    const name = (/^\s*name\s*=\s*"([^"]+)"/m.exec(b) || [])[1] ?? null;
    const version = (/^\s*version\s*=\s*"([^"]+)"/m.exec(b) || [])[1] ?? null;
    let local = /source\s*=\s*\{[^}]*\b(editable|virtual|path|directory)\b/.test(b);
    if (format === 'Cargo.lock' && !/^\s*source\s*=/m.test(b)) local = true;
    return { name, version, local };
  });
  return { raw, entries, structureRecognized: raw > 0 || text.trim().length === 0 };
}

function readNpmLock(text) {
  let j; try { j = JSON.parse(text); } catch { return { raw: 0, entries: [], structureRecognized: false }; }
  if (j.packages && typeof j.packages === 'object') {
    const keys = Object.keys(j.packages);
    const entries = keys.map(k => {
      const p = j.packages[k] ?? {};
      const name = p.name || k.replace(/^.*node_modules\//, '') || '(root)';
      const local = k === '' || p.link === true || (typeof p.resolved === 'string' && p.resolved.startsWith('file:')) || (typeof p.version === 'string' && p.version.startsWith('file:'));
      return { name, version: p.version ?? null, local };
    });
    return { raw: keys.length, entries, structureRecognized: true };
  }
  if (j.dependencies && typeof j.dependencies === 'object') {
    const entries = [];
    const walk = node => {
      for (const [name, p] of Object.entries(node)) {
        const local = typeof p.version === 'string' && (p.version.startsWith('file:') || p.version.startsWith('link:'));
        entries.push({ name, version: p.version ?? null, local });
        if (p.dependencies) walk(p.dependencies);
      }
    };
    walk(j.dependencies);
    return { raw: entries.length, entries, structureRecognized: true };
  }
  return { raw: 0, entries: [], structureRecognized: false };
}

function readPnpmLock(text) {
  const lines = text.split(/\r?\n/);
  let section = null, sectionIndent = -1, keyIndent = -1;
  const hasHeader = /^lockfileVersion:/m.test(text) && /^importers:/m.test(text);
  const pkgEntries = [], snapEntries = [];
  for (const line of lines) {
    if (!line.trim() || /^\s*#/.test(line)) continue;
    const indent = line.length - line.trimStart().length;
    const top = /^(snapshots|packages|importers):\s*(\{\})?\s*$/.exec(line);
    if (top && indent === 0) { section = top[1]; sectionIndent = 0; keyIndent = -1; continue; }
    if (indent === 0 && /^\S/.test(line)) { section = null; keyIndent = -1; continue; }
    if (!section || section === 'importers') continue;
    if (keyIndent === -1 && indent > sectionIndent) keyIndent = indent;
    if (indent !== keyIndent) continue;
    const qm = /^\s+(['"])(.+?)\1:\s*(.*)$/.exec(line);
    const um = !qm ? /^\s+(.+?):\s*(?:\{\s*\}|\s*)$/.exec(line) : null;
    const rawKey = qm ? qm[2] : (um ? um[1] : null);
    if (!rawKey) continue;
    const key = rawKey.trim().replace(/^\//, '');
    const paren = key.indexOf('(');
    const core = paren > 0 ? key.slice(0, paren) : key;
    const at = core.lastIndexOf('@');
    const name = at > 0 ? core.slice(0, at) : core;
    let version = at > 0 ? core.slice(at + 1) : null;
    if (version) version = version.replace(/_.*$/, '');
    const isLocal = /(?:^|@)(?:file|link|workspace|portal):/i.test(core);
    (section === 'packages' ? pkgEntries : snapEntries).push({ name, version, local: isLocal, key: rawKey.trim() });
  }
  const entries = pkgEntries.length > 0 ? pkgEntries : snapEntries;
  for (let i = 0; i < lines.length; i++) {
    if (/resolution:\s*\{[^}]*type:\s*directory/.test(lines[i]) || /^\s+resolution:\s*\{\s*tarball:\s*file:/.test(lines[i])) {
      for (let k = i - 1; k >= 0 && k > i - 40; k--) {
        const qm = /^\s+(['"])(.+?)\1:\s*$/.exec(lines[k]);
        const um = !qm ? /^\s+(.+?):\s*$/.exec(lines[k]) : null;
        const kHit = qm ? qm[2] : (um ? um[1] : null);
        if (kHit) { const e = entries.find(x => x.key === kHit.trim()); if (e) e.local = true; break; }
      }
    }
  }
  return { raw: entries.length, entries, structureRecognized: entries.length > 0 || hasHeader };
}

function readGoSum(text) {
  const seen = new Map();
  for (const line of text.split(/\r?\n/)) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 2) continue;
    const mod = parts[0], ver = parts[1].replace(/\/go\.mod$/, ''), key = mod + '@' + ver;
    if (!seen.has(key)) seen.set(key, { name: mod, version: ver, local: false });
  }
  const entries = [...seen.values()];
  return { raw: entries.length, entries, structureRecognized: entries.length > 0 };
}

const READERS = {
  'uv.lock': t => readTomlLock(t, 'uv.lock'),
  'poetry.lock': t => readTomlLock(t, 'poetry.lock'),
  'pdm.lock': t => readTomlLock(t, 'pdm.lock'),
  'Cargo.lock': t => readTomlLock(t, 'Cargo.lock'),
  'package-lock.json': readNpmLock, 'npm-shrinkwrap.json': readNpmLock,
  'pnpm-lock.yaml': readPnpmLock, 'go.sum': readGoSum,
};

export function readLockfile(format, text) {
  if (UNPARSEABLE.has(format)) return { format, ecosystem: null, parseable: false, reason: "binary_format", raw: null, locals: null, expected: null, accepted: 0 };
  const reader = READERS[format];
  if (!reader) return { format, ecosystem: null, parseable: false, reason: "unsupported_format", raw: null, locals: null, expected: null, accepted: 0 };
  const { raw, entries, structureRecognized } = reader(text);
  if (!structureRecognized) return { format, ecosystem: ECOSYSTEM[format] ?? null, parseable: false, reason: "structure_not_recognized", raw: null, locals: null, expected: null, accepted: 0 };
  const pattern = VERSION_FAMILY[format] ?? LOOSE;
  const externals = entries.filter(e => !e.local);
  const accepted = externals.filter(e => e.version && pattern.test(String(e.version)));
  return { format, ecosystem: ECOSYSTEM[format] ?? null, parseable: true, raw, locals: entries.length - externals.length, expected: externals.length, accepted: accepted.length };
}

export function buildUsageReceipt(filename, content, { repo = "local/workspace" } = {}) {
  const base = basename(String(filename || ""));
  const rawText = String(content || "");
  const lockfileSha256 = createHash("sha256").update(rawText, "utf8").digest("hex");
  const reading = readLockfile(base, rawText);
  const gate = !reading.parseable ? "FORMAT_UNPARSEABLE" : (reading.accepted !== reading.expected ? "DENOMINATOR_UNRECONCILED" : "RECONCILED");
  const cap = gate === "RECONCILED" ? "ALLOW" : "INDETERMINATE";
  const delta = reading.parseable ? (reading.expected - reading.accepted) : null;
  const core = {
    schema: "REPOVERIFY_PROOF_OF_USE_V1",
    repo: String(repo || "local/workspace").trim(),
    lockfile: base,
    ecosystem: reading.ecosystem || null,
    lockfileSha256,
    raw: reading.raw ?? null,
    locals: reading.locals ?? null,
    expected: reading.expected ?? null,
    accepted: reading.accepted ?? 0,
    delta,
    gate,
    cap,
  };
  const receiptSha256 = createHash("sha256").update(JSON.stringify(core), "utf8").digest("hex");
  return { ...core, receiptSha256 };
}

if (process.argv[1] && process.argv[1].endsWith("verify-local.mjs")) {
  const args = process.argv.slice(2);
  const repoArg = args.find(a => a.startsWith("--repo="));
  const repo = repoArg ? repoArg.slice(7) : "local/workspace";
  const fileArg = args.find(a => !a.startsWith("--"));
  if (!fileArg) {
    console.error("Usage: node verify-local.mjs <chemin-lockfile> [--repo=owner/name]");
    process.exit(1);
  }
  const content = readFileSync(fileArg, "utf8");
  const receipt = buildUsageReceipt(fileArg, content, { repo });
  console.log("### 🛡️ Avis Certifié par Usage (`REPOVERIFY_PROOF_OF_USE_V1`)\n");
  console.log(`- **Dépôt / Projet testé :** \`${receipt.repo}\``);
  console.log(`- **Lockfile analysé :** \`${receipt.lockfile}\` (${receipt.ecosystem || "inconnu"})`);
  console.log(`- **Réconciliation I10 :** \`brut=${receipt.raw ?? "—"} · locaux=${receipt.locals ?? "—"} · attendu=${receipt.expected ?? "—"} · accepté=${receipt.accepted} · Δ=${receipt.delta ?? "—"}\``);
  console.log(`- **Porte structurelle :** \`${receipt.gate}\` (plafond verdict : \`${receipt.cap}\`)`);
  console.log(`- **SHA-256 Lockfile :** \`${receipt.lockfileSha256}\``);
  console.log(`- **SHA-256 Reçu d'exécution :** \`${receipt.receiptSha256}\`\n`);
  console.log("```json");
  console.log(JSON.stringify(receipt));
  console.log("```");
}
