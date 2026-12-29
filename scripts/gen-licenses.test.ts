import { describe, expect, it } from "vitest";
import {
  classifyOptionalNpmPackage,
  compareStrings,
  evaluateSpdxExpression,
  parseCargoLockExternalPackages,
  parsePnpmLockPackages,
  resolveNpmLicenseEntry,
  type NpmPackageMetadata,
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

  it("handles CRLF lockfiles identically to LF", () => {
    const cargoCrlf =
      '\r\n[[package]]\r\nname = "serde"\r\nversion = "1.0.228"\r\nsource = "registry+https://github.com/rust-lang/crates.io-index"\r\n';
    expect(parseCargoLockExternalPackages(cargoCrlf)).toEqual([
      {
        name: "serde",
        version: "1.0.228",
        source: "registry+https://github.com/rust-lang/crates.io-index",
      },
    ]);

    const pnpmCrlf =
      "lockfileVersion: '9.0'\r\n\r\npackages:\r\n\r\n  clsx@2.1.1:\r\n    resolution: {integrity: sha512-def}\r\n\r\nsnapshots:\r\n\r\n  clsx@2.1.1: {}\r\n";
    expect(parsePnpmLockPackages(pnpmCrlf)).toEqual([{ name: "clsx", version: "2.1.1" }]);
  });

  it("produces identical optional npm metadata across macOS and Linux installations", () => {
    const lockPkgs = [
      { name: "@oxlint/binding-darwin-arm64", version: "1.99.0" },
      { name: "@oxlint/binding-linux-x64-gnu", version: "1.99.0" },
      { name: "@tauri-apps/cli-darwin-arm64", version: "2.13.1" },
      { name: "@tauri-apps/cli-linux-x64-gnu", version: "2.13.1" },
      { name: "fsevents", version: "2.3.3" },
    ];

    const sharedParents = new Map<string, NpmPackageMetadata>([
      ["oxlint", { license: "MIT", repository: "https://github.com/oxc-project/oxc" }],
      [
        "@tauri-apps/cli",
        { license: "Apache-2.0 OR MIT", repository: "https://github.com/tauri-apps/tauri" },
      ],
    ]);

    const macInstalled = new Map<string, NpmPackageMetadata>([
      ["@oxlint/binding-darwin-arm64@1.99.0", { license: "MIT", repository: null }],
      ["@tauri-apps/cli-darwin-arm64@2.13.1", { license: "MIT OR Apache-2.0", repository: null }],
      ["fsevents@2.3.3", { license: "MIT", repository: "https://github.com/fsevents/fsevents" }],
    ]);
    const linuxInstalled = new Map<string, NpmPackageMetadata>([
      ["@oxlint/binding-linux-x64-gnu@1.99.0", { license: "MIT", repository: null }],
      ["@tauri-apps/cli-linux-x64-gnu@2.13.1", { license: "Apache-2.0 OR MIT", repository: null }],
    ]);

    const macEntries = lockPkgs.map((lp) =>
      resolveNpmLicenseEntry(lp, macInstalled, sharedParents),
    );
    const linuxEntries = lockPkgs.map((lp) =>
      resolveNpmLicenseEntry(lp, linuxInstalled, sharedParents),
    );

    expect(macEntries).toEqual(linuxEntries);
    expect(macEntries[0]?.note).toBe("optional platform binary (oxlint)");
    expect(macEntries[1]?.note).toBe("optional platform binary (oxlint)");
    expect(macEntries[2]?.license).toBe("Apache-2.0 OR MIT");
    expect(macEntries[4]?.note).toBe("optional platform dependency");
    expect(classifyOptionalNpmPackage("clsx")).toBeNull();
  });

  it("still rejects disallowed copyleft licenses on installed optional npm binaries", () => {
    const installed = new Map<string, NpmPackageMetadata>([
      ["@oxlint/binding-linux-x64-gnu@1.99.0", { license: "GPL-3.0-only", repository: null }],
    ]);
    const parents = new Map<string, NpmPackageMetadata>([
      ["oxlint", { license: "MIT", repository: null }],
    ]);

    expect(() =>
      resolveNpmLicenseEntry(
        { name: "@oxlint/binding-linux-x64-gnu", version: "1.99.0" },
        installed,
        parents,
      ),
    ).toThrow(/Disallowed or unknown npm license/);
  });

  it("sorts strings using locale-independent code-unit order", () => {
    const items = ["infer", "Inflector", "cargo_toml", "cargo-platform"];
    expect([...items].sort(compareStrings)).toEqual([
      "Inflector",
      "cargo-platform",
      "cargo_toml",
      "infer",
    ]);
  });
});
