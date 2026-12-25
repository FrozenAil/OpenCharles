import { describe, expect, it } from "vitest";
import { scanSourceForWebkitIncompatibilities } from "./check-webkit.ts";

describe("Safari 15.4 WebKit compatibility scanner", () => {
  it("flags regex lookbehind and /v unicodeSets flag", () => {
    const issues = scanSourceForWebkitIncompatibilities(
      "sample.js",
      `const a = /(?<=foo)bar/g; const b = /(?<!baz)qux/; const c = /[a-z]/v;`,
    );
    expect(issues.map((i) => i.rule)).toEqual([
      "regex-lookbehind",
      "regex-lookbehind",
      "regex-v-flag",
    ]);
  });

  it("flags RegExp constructor lookbehind and unsupported startup APIs", () => {
    const issues = scanSourceForWebkitIncompatibilities(
      "startup.js",
      `
        const r = new RegExp("(?<=Bearer )\\\\w+");
        const g = Object.groupBy(items, (x) => x.k);
        const s = arr.toSorted();
        const p = Promise.withResolvers();
      `,
      { checkStartupRuntimeApis: true },
    );
    expect(issues.map((i) => i.rule)).toEqual([
      "regex-lookbehind",
      "safari15-static-api",
      "safari15-instance-api",
      "safari15-static-api",
    ]);
  });

  it("passes Safari 15.4 safe code without false positives", () => {
    const issues = scanSourceForWebkitIncompatibilities(
      "safe.js",
      `
        const sorted = [...arr].sort((a, b) => a - b);
        const reversed = [...arr].reverse();
        const re = /Bearer\\s+([A-Za-z0-9_-]+)/gi;
        const literalBracket = /[(?<=literal)]/;
      `,
      { checkStartupRuntimeApis: true },
    );
    expect(issues).toEqual([]);
  });
});
