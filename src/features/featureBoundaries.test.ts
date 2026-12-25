import fs from "node:fs";
import path from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";

const FEATURES_ROOT = path.resolve(process.cwd(), "src", "features");

function walkFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full));
    } else if (
      entry.isFile() &&
      /\.(?:ts|tsx)$/.test(entry.name) &&
      !entry.name.endsWith(".test.ts")
    ) {
      out.push(full);
    }
  }
  return out;
}

function resolveFeatureName(absPath: string): string | null {
  const rel = path.relative(FEATURES_ROOT, absPath);
  if (rel.startsWith("..")) {
    return null;
  }
  const first = rel.split(path.sep)[0];
  if (!first || first === "index.ts") {
    return null;
  }
  return first;
}

describe("Feature slice isolation invariant", () => {
  it("forbids cross-imports between sibling directories under src/features/", () => {
    const violations: string[] = [];
    for (const file of walkFiles(FEATURES_ROOT)) {
      const owner = resolveFeatureName(file);
      if (!owner) {
        continue;
      }
      const source = fs.readFileSync(file, "utf8");
      const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);

      const checkSpecifier = (spec: string): void => {
        let targetAbs: string | null = null;
        if (spec.startsWith(".")) {
          targetAbs = path.resolve(path.dirname(file), spec);
        } else if (spec.startsWith("@/features/")) {
          targetAbs = path.resolve(process.cwd(), "src", spec.slice(2));
        }
        if (!targetAbs) {
          return;
        }
        const targetFeature = resolveFeatureName(targetAbs);
        if (targetFeature && targetFeature !== owner) {
          violations.push(
            `${path.relative(process.cwd(), file)} (${owner}) imports ${spec} (${targetFeature})`,
          );
        }
      };

      const visit = (node: ts.Node): void => {
        if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
          checkSpecifier(node.moduleSpecifier.text);
        } else if (
          ts.isExportDeclaration(node) &&
          node.moduleSpecifier &&
          ts.isStringLiteral(node.moduleSpecifier)
        ) {
          checkSpecifier(node.moduleSpecifier.text);
        }
        ts.forEachChild(node, visit);
      };
      visit(sf);
    }
    expect(violations).toEqual([]);
  });
});
