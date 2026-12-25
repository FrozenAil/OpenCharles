import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

export interface WebkitIssue {
  file: string;
  line: number;
  column: number;
  rule: string;
  message: string;
}

const FORBIDDEN_STATIC_APIS: ReadonlyArray<readonly [string, string]> = [
  ["Promise", "withResolvers"],
  ["Object", "groupBy"],
  ["Map", "groupBy"],
  ["Array", "fromAsync"],
  ["Atomics", "waitAsync"],
  ["CSS", "registerProperty"],
  ["Uint8Array", "fromBase64"],
  ["Uint8Array", "fromHex"],
  ["Intl", "supportedValuesOf"],
];

const FORBIDDEN_INSTANCE_METHODS = new Set<string>([
  "toSorted",
  "toReversed",
  "toSpliced",
  "isWellFormed",
  "toWellFormed",
  "showPicker",
]);

function hasLookbehind(pattern: string): boolean {
  let inCharClass = false;
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === "\\") {
      i += 1;
      continue;
    }
    if (ch === "[" && !inCharClass) {
      inCharClass = true;
      continue;
    }
    if (ch === "]" && inCharClass) {
      inCharClass = false;
      continue;
    }
    if (
      !inCharClass &&
      ch === "(" &&
      pattern[i + 1] === "?" &&
      pattern[i + 2] === "<" &&
      (pattern[i + 3] === "=" || pattern[i + 3] === "!")
    ) {
      return true;
    }
  }
  return false;
}

function splitRegexLiteral(raw: string): { pattern: string; flags: string } | null {
  if (!raw.startsWith("/")) {
    return null;
  }
  let inCharClass = false;
  for (let i = 1; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === "\\") {
      i += 1;
      continue;
    }
    if (ch === "[" && !inCharClass) {
      inCharClass = true;
      continue;
    }
    if (ch === "]" && inCharClass) {
      inCharClass = false;
      continue;
    }
    if (ch === "/" && !inCharClass) {
      return {
        pattern: raw.slice(1, i),
        flags: raw.slice(i + 1),
      };
    }
  }
  return null;
}

export function scanSourceForWebkitIncompatibilities(
  filePath: string,
  source: string,
  options?: { checkStartupRuntimeApis?: boolean },
): WebkitIssue[] {
  const checkApis = options?.checkStartupRuntimeApis ?? true;
  const issues: WebkitIssue[] = [];
  const sourceFile = ts.createSourceFile(
    filePath,
    source,
    ts.ScriptTarget.Latest,
    true,
    filePath.endsWith(".tsx")
      ? ts.ScriptKind.TSX
      : filePath.endsWith(".ts")
        ? ts.ScriptKind.TS
        : ts.ScriptKind.JS,
  );

  const report = (node: ts.Node, rule: string, message: string): void => {
    const pos = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
    issues.push({
      file: filePath,
      line: pos.line + 1,
      column: pos.character + 1,
      rule,
      message,
    });
  };

  const inspectRegexParts = (node: ts.Node, pattern: string, flags: string): void => {
    if (flags.includes("v")) {
      report(node, "regex-v-flag", "Regex unicodeSets flag (/v) requires Safari 17+.");
    }
    if (hasLookbehind(pattern)) {
      report(
        node,
        "regex-lookbehind",
        "Regex lookbehind (?<=...) / (?<!...) requires Safari 16.4+.",
      );
    }
  };

  const visit = (node: ts.Node): void => {
    if (ts.isRegularExpressionLiteral(node)) {
      const parts = splitRegexLiteral(node.text);
      if (parts) {
        inspectRegexParts(node, parts.pattern, parts.flags);
      }
    } else if (
      (ts.isNewExpression(node) || ts.isCallExpression(node)) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === "RegExp" &&
      node.arguments &&
      node.arguments.length >= 1
    ) {
      const first = node.arguments[0];
      const second = node.arguments[1];
      if (first && ts.isStringLiteralLike(first)) {
        const flags = second && ts.isStringLiteralLike(second) ? second.text : "";
        inspectRegexParts(node, first.text, flags);
      }
    } else if (ts.isImportDeclaration(node) && node.attributes) {
      report(
        node,
        "import-attributes",
        "Uncompiled import attributes are unsupported in Safari 15.4.",
      );
    } else if (
      checkApis &&
      ts.isCallExpression(node) &&
      node.expression.kind === ts.SyntaxKind.ImportKeyword &&
      node.arguments.length >= 2
    ) {
      report(
        node,
        "import-attributes",
        "Dynamic import attributes are unsupported in Safari 15.4.",
      );
    } else if (checkApis && ts.isPropertyAccessExpression(node)) {
      const propName = node.name.text;
      if (ts.isIdentifier(node.expression)) {
        const objName = node.expression.text;
        for (const [obj, method] of FORBIDDEN_STATIC_APIS) {
          if (objName === obj && propName === method) {
            report(node, "safari15-static-api", `${obj}.${method} is unavailable in Safari 15.4.`);
          }
        }
      }
      if (FORBIDDEN_INSTANCE_METHODS.has(propName)) {
        if (ts.isCallExpression(node.parent) && node.parent.expression === node) {
          report(node, "safari15-instance-api", `.${propName}() is unavailable in Safari 15.4.`);
        }
      }
    }

    ts.forEachChild(node, visit);
  };

  visit(sourceFile);
  return issues;
}

function walkJsFiles(dir: string): string[] {
  if (!fs.existsSync(dir)) {
    return [];
  }
  const results: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkJsFiles(full));
    } else if (entry.isFile() && /\.(?:m?js|cjs)$/.test(entry.name)) {
      results.push(full);
    }
  }
  return results;
}

function collectStartupGraph(distDir: string): Set<string> {
  const startup = new Set<string>();
  const indexHtmlPath = path.join(distDir, "index.html");
  if (!fs.existsSync(indexHtmlPath)) {
    return startup;
  }
  const html = fs.readFileSync(indexHtmlPath, "utf8");
  const scriptSrcRe = /<script[^>]+src=["']([^"']+)["']/gi;
  const modulePreloadRe = /<link[^>]+rel=["']modulepreload["'][^>]+href=["']([^"']+)["']/gi;
  const queue: string[] = [];

  for (const re of [scriptSrcRe, modulePreloadRe]) {
    let match: RegExpExecArray | null = re.exec(html);
    while (match !== null) {
      const ref = match[1];
      if (ref && !ref.startsWith("http://") && !ref.startsWith("https://")) {
        const cleaned = ref.replace(/^\.\//, "").replace(/^\//, "");
        const resolved = path.resolve(distDir, cleaned);
        if (fs.existsSync(resolved) && !startup.has(resolved)) {
          startup.add(resolved);
          queue.push(resolved);
        }
      }
      match = re.exec(html);
    }
  }

  const staticImportRe = /(?:import|export)\s+(?:[^"']*?\s+from\s+)?["'](\.[^"']+)["']/g;
  while (queue.length > 0) {
    const current = queue.pop();
    if (!current) {
      continue;
    }
    const content = fs.readFileSync(current, "utf8");
    staticImportRe.lastIndex = 0;
    let match: RegExpExecArray | null = staticImportRe.exec(content);
    while (match !== null) {
      const spec = match[1];
      if (spec) {
        const resolved = path.resolve(path.dirname(current), spec);
        if (fs.existsSync(resolved) && !startup.has(resolved)) {
          startup.add(resolved);
          queue.push(resolved);
        }
      }
      match = staticImportRe.exec(content);
    }
  }

  return startup;
}

function runCli(): void {
  const distDir = path.resolve(process.cwd(), "dist");
  if (!fs.existsSync(distDir)) {
    process.stderr.write(`check-webkit: dist directory not found at ${distDir}\n`);
    process.exit(1);
  }

  const allFiles = walkJsFiles(distDir);
  if (allFiles.length === 0) {
    process.stderr.write(`check-webkit: no JS bundles found in ${distDir}\n`);
    process.exit(1);
  }

  const startupFiles = collectStartupGraph(distDir);
  const allIssues: WebkitIssue[] = [];
  for (const file of allFiles) {
    const source = fs.readFileSync(file, "utf8");
    const isStartup = startupFiles.has(file);
    const issues = scanSourceForWebkitIncompatibilities(file, source, {
      checkStartupRuntimeApis: isStartup,
    });
    allIssues.push(...issues);
  }

  if (allIssues.length > 0) {
    for (const issue of allIssues) {
      process.stderr.write(
        `${path.relative(process.cwd(), issue.file)}:${issue.line}:${issue.column} [${issue.rule}] ${issue.message}\n`,
      );
    }
    process.exit(1);
  }

  process.stdout.write(
    `Safari 15.4 startup API and bundle syntax checks passed (${allFiles.length} bundles, ${startupFiles.size} startup modules)\n`,
  );
}

const isMainModule =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMainModule) {
  runCli();
}
