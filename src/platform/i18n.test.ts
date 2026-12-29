import fs from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  LOCALE_STORAGE_KEY,
  detectInitialLocale,
  getMessages,
  translateActionCategory,
  translateActionTitle,
} from "./i18n";

describe("i18n locale detection & dictionary completeness", () => {
  afterEach(() => {
    localStorage.clear();
    vi.restoreAllMocks();
  });

  it("defaults to zh-CN when navigator.language contains zh and en-US otherwise", () => {
    const langSpy = vi.spyOn(navigator, "language", "get");
    const langsSpy = vi.spyOn(navigator, "languages", "get");

    langSpy.mockReturnValue("zh-CN");
    langsSpy.mockReturnValue(["zh-CN"]);
    expect(detectInitialLocale()).toBe("zh-CN");

    langSpy.mockReturnValue("zh-TW");
    langsSpy.mockReturnValue(["zh-TW"]);
    expect(detectInitialLocale()).toBe("zh-CN");

    langSpy.mockReturnValue("en-US");
    langsSpy.mockReturnValue(["en-US"]);
    expect(detectInitialLocale()).toBe("en-US");

    langSpy.mockReturnValue("ja-JP");
    langsSpy.mockReturnValue(["ja-JP"]);
    expect(detectInitialLocale()).toBe("en-US");
  });

  it("respects persisted localStorage override over navigator.language", () => {
    const langSpy = vi.spyOn(navigator, "language", "get");
    langSpy.mockReturnValue("zh-CN");

    localStorage.setItem(LOCALE_STORAGE_KEY, "en-US");
    expect(detectInitialLocale()).toBe("en-US");

    localStorage.setItem(LOCALE_STORAGE_KEY, "zh-CN");
    langSpy.mockReturnValue("en-US");
    expect(detectInitialLocale()).toBe("zh-CN");
  });

  it("translates action titles and categories cleanly for zh-CN and en-US", () => {
    expect(getMessages("zh-CN").toolbar.structure).toBe("结构");
    expect(getMessages("en-US").toolbar.structure).toBe("Structure");
    expect(getMessages("zh-CN").classicTools.precedenceTitle).toContain("Block > Allow > Normal");
    expect(getMessages("en-US").classicTools.precedenceTitle).toContain(
      "Block List > Allow List > Normal",
    );
    expect(getMessages("zh-CN").flowDiff.title).toContain("Diff");
    expect(getMessages("en-US").inspector.modeGraphql).toBe("GraphQL");
    expect(getMessages("zh-CN").inspector.modeMsgpack).toBe("MessagePack");
    expect(translateActionTitle("capture.upstreamProxy", "Configure", "zh-CN")).toContain(
      "上游代理",
    );
    expect(translateActionTitle("tools.blockList", "Block List", "zh-CN")).toContain("黑名单");
    expect(translateActionTitle("flow.compareWithBaseline", "Compare", "zh-CN")).toContain("基准");
    expect(translateActionCategory("Capture", "zh-CN")).toBe("抓包");
    expect(translateActionCategory("Capture", "en-US")).toBe("Capture");
  });
});

describe("Tauri window drag capability invariant", () => {
  it("grants start-dragging and toggle-maximize permissions in default.json", () => {
    const capPath = path.resolve(process.cwd(), "src-tauri", "capabilities", "default.json");
    const cap = JSON.parse(fs.readFileSync(capPath, "utf8")) as { permissions: string[] };
    expect(cap.permissions).toContain("core:window:allow-start-dragging");
    expect(cap.permissions).toContain("core:window:allow-toggle-maximize");
  });
});
