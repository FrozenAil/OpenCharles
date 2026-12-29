import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export interface LicenseEntry {
  name: string;
  version: string;
  license: string;
  repository: string | null;
  note?: string;
}

export interface NpmPackageMetadata {
  license: string;
  repository: string | null;
}

export function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

const APPROVED_LICENSES = new Set<string>([
  "MIT",
  "MIT-0",
  "Apache-2.0",
  "Apache-2.0 WITH LLVM-exception",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "ISC",
  "0BSD",
  "Zlib",
  "Unlicense",
  "CC0-1.0",
  "Unicode-3.0",
  "Unicode-DFS-2016",
  "BSL-1.0",
  "BlueOak-1.0.0",
  "MPL-2.0",
  "OFL-1.1",
  "CDLA-Permissive-2.0",
]);

const OPTIONAL_NPM_FALLBACK_LICENSES: ReadonlyArray<readonly [string, string]> = [
  ["@oxfmt/binding-", "oxfmt"],
  ["@oxlint/binding-", "oxlint"],
  ["@rolldown/binding-", "rolldown"],
  ["@tauri-apps/cli-", "@tauri-apps/cli"],
  ["lightningcss-", "lightningcss"],
];

const EXPLICIT_NPM_FALLBACK_LICENSES: Record<string, string> = {
  fsevents: "MIT",
  "napi-windows-process-start-time": "MIT",
};

type SpdxAst =
  | { kind: "lic"; value: string }
  | { kind: "and"; left: SpdxAst; right: SpdxAst }
  | { kind: "or"; left: SpdxAst; right: SpdxAst };

function tokenizeSpdx(expr: string): string[] {
  const normalized = expr
    .replace(/\s*\/\s*/g, " OR ")
    .replace(/\s+/g, " ")
    .trim();
  const tokens: string[] = [];
  let i = 0;
  while (i < normalized.length) {
    const ch = normalized[i];
    if (!ch || ch === " ") {
      i += 1;
      continue;
    }
    if (ch === "(" || ch === ")") {
      tokens.push(ch);
      i += 1;
      continue;
    }
    let end = i;
    while (end < normalized.length) {
      const c = normalized[end];
      if (!c || c === " " || c === "(" || c === ")") {
        break;
      }
      end += 1;
    }
    tokens.push(normalized.slice(i, end));
    i = end;
  }

  // Merge "<id> WITH <exception>" into a single license token.
  const merged: string[] = [];
  for (let idx = 0; idx < tokens.length; idx += 1) {
    const cur = tokens[idx];
    const next = tokens[idx + 1];
    const exc = tokens[idx + 2];
    if (cur && next === "WITH" && exc) {
      merged.push(`${cur} WITH ${exc}`);
      idx += 2;
    } else if (cur) {
      merged.push(cur);
    }
  }
  return merged;
}

function parseSpdx(expr: string): SpdxAst {
  const tokens = tokenizeSpdx(expr);
  let pos = 0;

  const parsePrimary = (): SpdxAst => {
    const tok = tokens[pos];
    if (!tok) {
      throw new Error(`Unexpected end of SPDX expression: "${expr}"`);
    }
    if (tok === "(") {
      pos += 1;
      const inner = parseOr();
      if (tokens[pos] !== ")") {
        throw new Error(`Unmatched "(" in SPDX expression: "${expr}"`);
      }
      pos += 1;
      return inner;
    }
    if (tok === ")" || tok === "AND" || tok === "OR") {
      throw new Error(`Unexpected token "${tok}" in SPDX expression: "${expr}"`);
    }
    pos += 1;
    return { kind: "lic", value: tok };
  };

  const parseAnd = (): SpdxAst => {
    let left = parsePrimary();
    while (tokens[pos] === "AND") {
      pos += 1;
      left = { kind: "and", left, right: parsePrimary() };
    }
    return left;
  };

  const parseOr = (): SpdxAst => {
    let left = parseAnd();
    while (tokens[pos] === "OR") {
      pos += 1;
      left = { kind: "or", left, right: parseAnd() };
    }
    return left;
  };

  const ast = parseOr();
  if (pos !== tokens.length) {
    throw new Error(
      `Unexpected trailing token "${tokens[pos] ?? ""}" in SPDX expression: "${expr}"`,
    );
  }
  return ast;
}

function isForbiddenCopyleft(id: string): boolean {
  const upper = id.toUpperCase();
  return (
    upper.startsWith("GPL-") ||
    upper.startsWith("AGPL-") ||
    upper.startsWith("LGPL-") ||
    upper.startsWith("SSPL-") ||
    upper.startsWith("CC-BY-NC")
  );
}

export function evaluateSpdxExpression(expr: string): { allowed: boolean; elected: string[] } {
  const trimmed = expr.trim();
  if (!trimmed || trimmed === "NONE") {
    return { allowed: false, elected: [] };
  }
  const ast = parseSpdx(trimmed);

  const evalNode = (node: SpdxAst): { allowed: boolean; elected: string[] } => {
    if (node.kind === "lic") {
      if (isForbiddenCopyleft(node.value) || !APPROVED_LICENSES.has(node.value)) {
        return { allowed: false, elected: [] };
      }
      return { allowed: true, elected: [node.value] };
    }
    if (node.kind === "and") {
      const l = evalNode(node.left);
      const r = evalNode(node.right);
      if (!l.allowed || !r.allowed) {
        return { allowed: false, elected: [] };
      }
      return { allowed: true, elected: [...l.elected, ...r.elected] };
    }
    const l = evalNode(node.left);
    if (l.allowed) {
      return l;
    }
    return evalNode(node.right);
  };

  return evalNode(ast);
}

interface CargoLockPkg {
  name: string;
  version: string;
  source?: string;
}

export function parseCargoLockExternalPackages(lockText: string): CargoLockPkg[] {
  const normalized = lockText.replace(/\r\n/g, "\n");
  const blocks = normalized.split("[[package]]").slice(1);
  const out: CargoLockPkg[] = [];
  for (const block of blocks) {
    const nameMatch = /^name\s*=\s*"([^"]+)"/m.exec(block);
    const versionMatch = /^version\s*=\s*"([^"]+)"/m.exec(block);
    const sourceMatch = /^source\s*=\s*"([^"]+)"/m.exec(block);
    const name = nameMatch?.[1];
    const version = versionMatch?.[1];
    const source = sourceMatch?.[1];
    if (name && version && source) {
      out.push({ name, version, source });
    }
  }
  return out;
}

interface CargoMetadataPackage {
  name: string;
  version: string;
  license?: string | null;
  repository?: string | null;
  source?: string | null;
}

function collectCargoLicenses(repoRoot: string): LicenseEntry[] {
  const lockPath = path.join(repoRoot, "Cargo.lock");
  const lockText = fs.readFileSync(lockPath, "utf8");
  const lockPkgs = parseCargoLockExternalPackages(lockText);

  const cargoBin = path.join(os.homedir(), ".cargo", "bin");
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PATH: process.env.PATH ? `${cargoBin}${path.delimiter}${process.env.PATH}` : cargoBin,
  };
  const stdout = execFileSync(
    "cargo",
    ["metadata", "--format-version", "1", "--locked", "--all-features"],
    {
      cwd: repoRoot,
      env,
      maxBuffer: 64 * 1024 * 1024,
    },
  ).toString("utf8");

  const meta = JSON.parse(stdout) as { packages: CargoMetadataPackage[] };
  const byKey = new Map<string, CargoMetadataPackage>();
  for (const pkg of meta.packages) {
    if (pkg.source) {
      byKey.set(`${pkg.name}@${pkg.version}`, pkg);
    }
  }

  const entries: LicenseEntry[] = [];
  const unresolved: string[] = [];
  for (const lp of lockPkgs) {
    const key = `${lp.name}@${lp.version}`;
    const pkg = byKey.get(key);
    const lic = pkg?.license?.trim() ?? "";
    if (!pkg || !lic) {
      unresolved.push(key);
      continue;
    }
    const evalRes = evaluateSpdxExpression(lic);
    if (!evalRes.allowed) {
      throw new Error(`Disallowed or unknown Cargo license for ${key}: "${lic}"`);
    }
    const electedNote =
      lic.includes("LGPL") || lic.includes("GPL")
        ? `elected ${evalRes.elected.join(" + ")}`
        : undefined;
    entries.push({
      name: lp.name,
      version: lp.version,
      license: lic,
      repository: pkg.repository ?? null,
      note: electedNote,
    });
  }

  if (unresolved.length > 0) {
    throw new Error(`Cargo packages missing SPDX license metadata: ${unresolved.join(", ")}`);
  }

  entries.sort((a, b) => compareStrings(a.name, b.name) || compareStrings(a.version, b.version));
  return entries;
}

export function parsePnpmLockPackages(lockText: string): Array<{ name: string; version: string }> {
  const normalized = lockText.replace(/\r\n/g, "\n");
  const pkgHeaderIdx = normalized.indexOf("\npackages:\n");
  if (pkgHeaderIdx < 0) {
    throw new Error("Could not find packages: section in pnpm-lock.yaml");
  }
  const snapHeaderIdx = normalized.indexOf("\nsnapshots:\n", pkgHeaderIdx);
  const section = normalized.slice(
    pkgHeaderIdx,
    snapHeaderIdx > pkgHeaderIdx ? snapHeaderIdx : undefined,
  );
  const regex = /^  '?(@?[^@\s']+)@([^(': \r\n]+)'?:/gm;
  const seen = new Set<string>();
  const out: Array<{ name: string; version: string }> = [];
  let match: RegExpExecArray | null = regex.exec(section);
  while (match !== null) {
    const name = match[1];
    const version = match[2];
    if (name && version) {
      const key = `${name}@${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        out.push({ name, version });
      }
    }
    match = regex.exec(section);
  }
  return out;
}

interface PackageJsonLite {
  name?: string;
  version?: string;
  license?: string | { type?: string };
  licenses?: Array<string | { type?: string }>;
  repository?: string | { url?: string };
}

function extractNpmLicense(pj: PackageJsonLite): string | null {
  if (typeof pj.license === "string" && pj.license.trim()) {
    return pj.license.trim();
  }
  if (pj.license && typeof pj.license === "object" && typeof pj.license.type === "string") {
    return pj.license.type.trim();
  }
  if (Array.isArray(pj.licenses) && pj.licenses.length > 0) {
    const parts = pj.licenses
      .map((item) => (typeof item === "string" ? item : (item.type ?? "")))
      .map((s) => s.trim())
      .filter(Boolean);
    if (parts.length > 0) {
      return parts.join(" OR ");
    }
  }
  return null;
}

function extractNpmRepo(pj: PackageJsonLite): string | null {
  const raw = typeof pj.repository === "string" ? pj.repository : (pj.repository?.url ?? "");
  if (!raw) {
    return null;
  }
  return raw.replace(/^git\+/, "").replace(/\.git$/, "");
}

export function classifyOptionalNpmPackage(name: string): {
  note: string;
  parentName?: string;
  explicitLicense?: string;
} | null {
  for (const [prefix, parentName] of OPTIONAL_NPM_FALLBACK_LICENSES) {
    if (name.startsWith(prefix)) {
      return {
        note: `optional platform binary (${parentName})`,
        parentName,
      };
    }
  }
  const explicitLicense = EXPLICIT_NPM_FALLBACK_LICENSES[name];
  if (explicitLicense) {
    return {
      note: "optional platform dependency",
      explicitLicense,
    };
  }
  return null;
}

export function resolveNpmLicenseEntry(
  lp: { name: string; version: string },
  installedByKey: ReadonlyMap<string, NpmPackageMetadata>,
  installedByName: ReadonlyMap<string, NpmPackageMetadata>,
): LicenseEntry | null {
  const key = `${lp.name}@${lp.version}`;
  const installed = installedByKey.get(key);
  const optionalMeta = classifyOptionalNpmPackage(lp.name);
  let info = installed;

  if (optionalMeta?.parentName) {
    const parentInfo = installedByName.get(optionalMeta.parentName);
    if (parentInfo) {
      if (installed && !evaluateSpdxExpression(installed.license).allowed) {
        throw new Error(`Disallowed or unknown npm license for ${key}: "${installed.license}"`);
      }
      info = parentInfo;
    }
  } else if (optionalMeta?.explicitLicense) {
    if (installed && !evaluateSpdxExpression(installed.license).allowed) {
      throw new Error(`Disallowed or unknown npm license for ${key}: "${installed.license}"`);
    }
    info = { license: optionalMeta.explicitLicense, repository: null };
  }

  if (!info) {
    return null;
  }

  const evalRes = evaluateSpdxExpression(info.license);
  if (!evalRes.allowed) {
    throw new Error(`Disallowed or unknown npm license for ${key}: "${info.license}"`);
  }

  return {
    name: lp.name,
    version: lp.version,
    license: info.license,
    repository: info.repository,
    note: optionalMeta?.note,
  };
}

function collectNpmLicenses(repoRoot: string): LicenseEntry[] {
  const lockText = fs.readFileSync(path.join(repoRoot, "pnpm-lock.yaml"), "utf8");
  const lockPkgs = parsePnpmLockPackages(lockText);

  const installedByKey = new Map<string, NpmPackageMetadata>();
  const installedByName = new Map<string, NpmPackageMetadata>();

  const registerPkgJson = (pjPath: string): void => {
    if (!fs.existsSync(pjPath)) {
      return;
    }
    try {
      const pj = JSON.parse(fs.readFileSync(pjPath, "utf8")) as PackageJsonLite;
      if (!pj.name || !pj.version || pj.name === "opencharles") {
        return;
      }
      const lic = extractNpmLicense(pj);
      if (!lic) {
        return;
      }
      const info = { license: lic, repository: extractNpmRepo(pj) };
      installedByKey.set(`${pj.name}@${pj.version}`, info);
      if (!installedByName.has(pj.name)) {
        installedByName.set(pj.name, info);
      }
    } catch {
      // Ignore unreadable package.json files in transient caches
    }
  };

  const pnpmDir = path.join(repoRoot, "node_modules", ".pnpm");
  if (fs.existsSync(pnpmDir)) {
    const pnpmEntries = fs
      .readdirSync(pnpmDir, { withFileTypes: true })
      .sort((a, b) => compareStrings(a.name, b.name));
    for (const entry of pnpmEntries) {
      if (!entry.isDirectory()) {
        continue;
      }
      const nm = path.join(pnpmDir, entry.name, "node_modules");
      if (!fs.existsSync(nm)) {
        continue;
      }
      const nmEntries = fs
        .readdirSync(nm, { withFileTypes: true })
        .sort((a, b) => compareStrings(a.name, b.name));
      for (const sub of nmEntries) {
        if (sub.name.startsWith("@") && sub.isDirectory()) {
          const scopeDir = path.join(nm, sub.name);
          const scopedEntries = fs
            .readdirSync(scopeDir, { withFileTypes: true })
            .sort((a, b) => compareStrings(a.name, b.name));
          for (const scoped of scopedEntries) {
            registerPkgJson(path.join(scopeDir, scoped.name, "package.json"));
          }
        } else {
          registerPkgJson(path.join(nm, sub.name, "package.json"));
        }
      }
    }
  }

  const entries: LicenseEntry[] = [];
  const unresolved: string[] = [];

  for (const lp of lockPkgs) {
    const resolved = resolveNpmLicenseEntry(lp, installedByKey, installedByName);
    if (!resolved) {
      unresolved.push(`${lp.name}@${lp.version}`);
      continue;
    }
    entries.push(resolved);
  }

  if (unresolved.length > 0) {
    throw new Error(`npm packages missing license metadata: ${unresolved.join(", ")}`);
  }

  entries.sort((a, b) => compareStrings(a.name, b.name) || compareStrings(a.version, b.version));
  return entries;
}

function formatSummaryCounts(entries: LicenseEntry[]): Array<[string, number]> {
  const counts = new Map<string, number>();
  for (const e of entries) {
    counts.set(e.license, (counts.get(e.license) ?? 0) + 1);
  }
  return Array.from(counts.entries()).sort((a, b) => b[1] - a[1] || compareStrings(a[0], b[0]));
}

function escapeCell(text: string): string {
  return text.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

function renderMarkdown(cargo: LicenseEntry[], npm: LicenseEntry[]): string {
  const cargoCounts = formatSummaryCounts(cargo);
  const npmCounts = formatSummaryCounts(npm);
  const electedMulti = cargo.filter((e) => e.note);

  const lines: string[] = [
    "# Third-Party Licenses",
    "",
    "This file is deterministically generated from `Cargo.lock` (including optional `--all-features` / `plugins` dependencies) and `pnpm-lock.yaml` by `scripts/gen-licenses.ts`.",
    "",
    "Run `COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm gen:licenses` to regenerate, or add `--check` to verify zero drift and zero disallowed copyleft licenses.",
    "",
    "## Coverage Summary",
    "",
    "| Ecosystem | Source | Packages | Copyleft Violations |",
    "| :--- | :--- | ---: | ---: |",
    `| Rust (Cargo) | \`Cargo.lock\` (\`--all-features\`) | ${cargo.length} | 0 |`,
    `| JavaScript (npm) | \`pnpm-lock.yaml\` (all OS targets) | ${npm.length} | 0 |`,
    `| **Total** | — | **${cargo.length + npm.length}** | **0** |`,
    "",
    "## Multi-Licensing Elections",
    "",
    "Whenever a dependency offers an `OR` dual/multi-license choice, OpenCharles elects a permissive license (`Apache-2.0` or `MIT`).",
    "",
  ];

  if (electedMulti.length > 0) {
    for (const item of electedMulti) {
      lines.push(`- \`${item.name}@${item.version}\` (\`${item.license}\`): ${item.note}`);
    }
  } else {
    lines.push("- None required.");
  }

  lines.push(
    "",
    "## License Distribution",
    "",
    "### Rust (Cargo)",
    "",
    "| SPDX Expression | Count |",
    "| :--- | ---: |",
    ...cargoCounts.map(([lic, count]) => `| \`${escapeCell(lic)}\` | ${count} |`),
    "",
    "### JavaScript (npm)",
    "",
    "| SPDX Expression | Count |",
    "| :--- | ---: |",
    ...npmCounts.map(([lic, count]) => `| \`${escapeCell(lic)}\` | ${count} |`),
    "",
    `## Rust Dependencies (${cargo.length})`,
    "",
    "| Crate | Version | License | Notes |",
    "| :--- | :--- | :--- | :--- |",
    ...cargo.map(
      (e) =>
        `| \`${escapeCell(e.name)}\` | \`${escapeCell(e.version)}\` | \`${escapeCell(e.license)}\` | ${escapeCell(e.note ?? "")} |`,
    ),
    "",
    `## JavaScript Dependencies (${npm.length})`,
    "",
    "| Package | Version | License | Notes |",
    "| :--- | :--- | :--- | :--- |",
    ...npm.map(
      (e) =>
        `| \`${escapeCell(e.name)}\` | \`${escapeCell(e.version)}\` | \`${escapeCell(e.license)}\` | ${escapeCell(e.note ?? "")} |`,
    ),
    "",
  );

  return lines.join("\n");
}

function main(): void {
  const checkOnly = process.argv.includes("--check");
  const repoRoot = process.cwd();
  const outPath = path.join(repoRoot, "THIRD_PARTY_LICENSES.md");

  const cargo = collectCargoLicenses(repoRoot);
  const npm = collectNpmLicenses(repoRoot);
  const content = renderMarkdown(cargo, npm);

  if (checkOnly) {
    if (!fs.existsSync(outPath)) {
      throw new Error("THIRD_PARTY_LICENSES.md does not exist; run pnpm gen:licenses");
    }
    const existing = fs.readFileSync(outPath, "utf8");
    if (existing !== content) {
      throw new Error(
        "THIRD_PARTY_LICENSES.md is out of date; run COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm gen:licenses",
      );
    }
    process.stdout.write(
      `THIRD_PARTY_LICENSES.md is up to date (${cargo.length} Cargo + ${npm.length} npm = ${cargo.length + npm.length} packages, 0 copyleft violations)\n`,
    );
    return;
  }

  fs.writeFileSync(outPath, content, "utf8");
  process.stdout.write(
    `Generated THIRD_PARTY_LICENSES.md (${cargo.length} Cargo + ${npm.length} npm = ${cargo.length + npm.length} packages, 0 copyleft violations)\n`,
  );
}

const isMain =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]).endsWith(path.join("scripts", "gen-licenses.ts"));

if (isMain) {
  try {
    main();
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`gen-licenses failed: ${msg}\n`);
    process.exit(1);
  }
}
