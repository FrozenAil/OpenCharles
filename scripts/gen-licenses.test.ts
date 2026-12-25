import { describe, expect, it } from "vitest";
import {
  evaluateSpdxExpression,
  parseCargoLockExternalPackages,
  parsePnpmLockPackages,
} from "./gen-licenses.ts";

describe("gen-licenses SPDX compliance and lockfile parsing", () => {
  it("allows permissive OR alternatives while rejecting required copyleft licenses", () => {
    expect(evaluateSpdxExpression("MIT OR Apache-2.0 OR LGPL-2.1-or-later")).toEqual({
      allowed: true,
      elected: ["MIT"],
    });
    expect(evaluateSpdxExpression("(Apache-2.0 OR MIT) AND BSD-3-Clause").allowed).toBe(true);
    expect(evaluateSpdxExpression("Apache-2.0 WITH LLVM-exception").allowed).toBe(true);
    expect(evaluateSpdxExpression("CDLA-Permissive-2.0").allowed).toBe(true);
    expect(evaluateSpdxExpression("OFL-1.1").allowed).toBe(true);
    expect(evaluateSpdxExpression("MIT/Apache-2.0").allowed).toBe(true);

    expect(evaluateSpdxExpression("GPL-3.0-only").allowed).toBe(false);
    expect(evaluateSpdxExpression("AGPL-3.0-or-later").allowed).toBe(false);
    expect(evaluateSpdxExpression("LGPL-2.1-only").allowed).toBe(false);
    expect(evaluateSpdxExpression("MIT AND GPL-2.0-only").allowed).toBe(false);
    expect(evaluateSpdxExpression("CC-BY-NC-4.0").allowed).toBe(false);
  });

  it("extracts only external packages from Cargo.lock", () => {
    const sample = `
[[package]]
name = "och-core"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.228"
source = "registry+https://github.com/rust-lang/crates.io-index"
`;
    expect(parseCargoLockExternalPackages(sample)).toEqual([
      {
        name: "serde",
        version: "1.0.228",
        source: "registry+https://github.com/rust-lang/crates.io-index",
      },
    ]);
  });

  it("parses scoped and unscoped entries from pnpm-lock.yaml packages section", () => {
    const sample = `lockfileVersion: '9.0'

packages:

  '@fontsource-variable/inter@5.3.0':
    resolution: {integrity: sha512-abc}

  clsx@2.1.1:
    resolution: {integrity: sha512-def}

snapshots:

  clsx@2.1.1: {}
`;
    expect(parsePnpmLockPackages(sample)).toEqual([
      { name: "@fontsource-variable/inter", version: "5.3.0" },
      { name: "clsx", version: "2.1.1" },
    ]);
  });
});
