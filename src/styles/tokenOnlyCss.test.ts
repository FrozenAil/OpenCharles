import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const SRC_ROOT = path.resolve(process.cwd(), "src");
const ALLOW_FILE = path.join(SRC_ROOT, "styles", "tokens.css");
const COLOR_LITERAL_RE = /#[0-9a-fA-F]{3,8}\b|\b(?:rgba?|hsla?)\s*\(/g;

function walkSourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkSourceFiles(full));
    } else if (
      entry.isFile() &&
      /\.(?:css|ts|tsx)$/.test(entry.name) &&
      !entry.name.endsWith(".test.ts") &&
      !entry.name.endsWith(".test.tsx") &&
      !full.endsWith(path.join("src", "bindings.ts"))
    ) {
      out.push(full);
    }
  }
  return out;
}

describe("Token-only CSS invariant", () => {
  it("forbids hardcoded hex/rgb/hsl literals outside src/styles/tokens.css", () => {
    const violations: string[] = [];
    for (const file of walkSourceFiles(SRC_ROOT)) {
      if (file === ALLOW_FILE) {
        continue;
      }
      const lines = fs.readFileSync(file, "utf8").split(/\r?\n/);
      lines.forEach((line, idx) => {
        // Ignore pure URL fragments or IDs like #root / #123456 only inside code strings? Check matches strictly.
        const trimmed = line.trim();
        if (trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*")) {
          return;
        }
        if (trimmed.startsWith("#root")) {
          return;
        }
        COLOR_LITERAL_RE.lastIndex = 0;
        let match: RegExpExecArray | null = COLOR_LITERAL_RE.exec(line);
        while (match !== null) {
          // Allow deterministic [REDACTED:prefix#6hex] short-hash markers in mock/docs data.
          const prefix = line.slice(Math.max(0, match.index - 48), match.index);
          if (!prefix.includes("REDACTED:")) {
            violations.push(`${path.relative(process.cwd(), file)}:${idx + 1} -> ${match[0]}`);
          }
          match = COLOR_LITERAL_RE.exec(line);
        }
      });
    }
    expect(violations).toEqual([]);
  });
});
