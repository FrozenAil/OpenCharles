import { describe, expect, it } from "vitest";
import { OchvDecoderSession, OCHV_HEADER_BYTES, encodeOchvFrame } from "./ochvDecoder";

describe("OCHV v1 binary frame decoder", () => {
  it("roundtrips exact 52-byte header, host tree, rows, and AI detection", () => {
    const buffer = encodeOchvFrame({
      revision: 42,
      totalFlows: 100,
      matchedFlows: 2,
      otherHostsCount: 98,
      offset: 0,
      hostTree: [
        {
          host: "api.openai.com",
          scheme: "https",
          port: 443,
          flowCount: 2,
          totalBytes: 4096,
          errorCount: 1,
          focused: true,
        },
      ],
      rows: [
        {
          id: 10,
          state: "completed",
          mitm: true,
          port: 443,
          status: 200,
          scheme: "https",
          method: "POST",
          host: "api.openai.com",
          path: "/v1/chat/completions",
          contentType: "text/event-stream",
          reqBytes: 512,
          resBytes: 2048,
          startedAtMs: 1_700_000_000_010,
          durationMs: 123.45,
          error: null,
        },
        {
          id: 11,
          state: "failed",
          mitm: false,
          port: 443,
          status: null,
          scheme: "https",
          method: "GET",
          host: "api.openai.com",
          path: "/v1/models",
          contentType: null,
          reqBytes: 0,
          resBytes: 0,
          startedAtMs: 1_700_000_000_011,
          durationMs: 1.25,
          error: "reset by peer",
        },
      ],
    });

    // Exact byte count matching Rust `och_host::frame::encode_viewport_frame` unit test assertion!
    expect(buffer.byteLength).toBe(
      OCHV_HEADER_BYTES +
        (4 + 14 + 4 + 5 + 2 + 8 + 8 + 8 + 1) +
        (8 + 1 + 1 + 2 + 2 + 4 + 5 + 4 + 4 + 4 + 14 + 4 + 20 + 1 + 4 + 17 + 8 + 8 + 8 + 8 + 1) +
        (8 + 1 + 1 + 2 + 2 + 4 + 5 + 4 + 3 + 4 + 14 + 4 + 10 + 1 + 8 + 8 + 8 + 8 + 1 + 4 + 13),
    );

    const session = new OchvDecoderSession();
    const decoded = session.decode(buffer);
    expect(decoded.revision).toBe(42);
    expect(decoded.totalFlows).toBe(100);
    expect(decoded.matchedFlows).toBe(2);
    expect(decoded.otherHostsCount).toBe(98);
    expect(decoded.hostTree[0]?.host).toBe("api.openai.com");
    expect(decoded.hostTree[0]?.focused).toBe(true);
    expect(decoded.rows[0]?.id).toBe(10);
    expect(decoded.rows[0]?.isAi).toBe(true);
    expect(decoded.rows[0]?.mitm).toBe(true);
    expect(decoded.rows[0]?.durationMs).toBeCloseTo(123.45, 5);
    expect(decoded.rows[1]?.status).toBeNull();
    expect(decoded.rows[1]?.error).toBe("reset by peer");
  });

  it("reuses unchanged FlowRow object references via structural sharing", () => {
    const session = new OchvDecoderSession();
    const baseRow = {
      id: 1,
      state: "completed" as const,
      mitm: true,
      port: 443,
      status: 200,
      scheme: "https",
      method: "GET",
      host: "order-svc.local",
      path: "/v1/orders",
      contentType: "application/json",
      reqBytes: 0,
      resBytes: 512,
      startedAtMs: 1_700_000_000_000,
      durationMs: 12.5,
      error: null,
    };

    const frame1 = session.decode(
      encodeOchvFrame({
        revision: 1,
        totalFlows: 2,
        matchedFlows: 2,
        otherHostsCount: 0,
        offset: 0,
        hostTree: [],
        rows: [baseRow, { ...baseRow, id: 2, state: "streaming", resBytes: 100 }],
      }),
    );

    const frame2 = session.decode(
      encodeOchvFrame({
        revision: 2,
        totalFlows: 2,
        matchedFlows: 2,
        otherHostsCount: 0,
        offset: 0,
        hostTree: [],
        rows: [baseRow, { ...baseRow, id: 2, state: "streaming", resBytes: 240 }],
      }),
    );

    expect(frame2.reusedRowCount).toBe(1);
    expect(frame2.rows[0]).toBe(frame1.rows[0]);
    expect(frame2.rows[1]).not.toBe(frame1.rows[1]);
    expect(frame2.rows[1]?.resBytes).toBe(240);

    // Same revision and identical window metadata fast-path skip
    const frame2Dup = session.decode(
      encodeOchvFrame({
        revision: 2,
        totalFlows: 2,
        matchedFlows: 2,
        otherHostsCount: 0,
        offset: 0,
        hostTree: [],
        rows: [baseRow, { ...baseRow, id: 2, state: "streaming", resBytes: 240 }],
      }),
    );
    expect(frame2Dup.skippedSameRevision).toBe(true);

    // Same revision but different slice/rowsLen MUST decode (e.g. query changed while paused)
    const frame2Sliced = session.decode(
      encodeOchvFrame({
        revision: 2,
        totalFlows: 2,
        matchedFlows: 2,
        otherHostsCount: 0,
        offset: 1,
        hostTree: [],
        rows: [{ ...baseRow, id: 2, state: "streaming", resBytes: 240 }],
      }),
    );
    expect(frame2Sliced.skippedSameRevision).toBe(false);
    expect(frame2Sliced.offset).toBe(1);
  });

  it("supports optional ext_v1_1 extension fields when header flag bit0 is set", () => {
    const session = new OchvDecoderSession();
    const frame = session.decode(
      encodeOchvFrame({
        revision: 9,
        totalFlows: 1,
        matchedFlows: 1,
        otherHostsCount: 0,
        offset: 0,
        hostTree: [],
        includeExtV11: true,
        rows: [
          {
            id: 77,
            state: "completed",
            rowFlags: 0x01 | 0x02 | 0x04,
            mitm: true,
            port: 443,
            status: 200,
            scheme: "https",
            method: "POST",
            host: "custom.gateway.local",
            path: "/relay",
            contentType: "application/json",
            reqBytes: 100,
            resBytes: 200,
            startedAtMs: 1_700_000_000_100,
            durationMs: 88,
            error: null,
            aiModel: "claude-3-7-sonnet",
            ruleBadge: "Rewrite",
            processName: "claude",
          },
        ],
      }),
    );
    expect(frame.rows[0]?.isAi).toBe(true);
    expect(frame.rows[0]?.hasRuleHit).toBe(true);
    expect(frame.rows[0]?.aiModel).toBe("claude-3-7-sonnet");
    expect(frame.rows[0]?.ruleBadge).toBe("Rewrite");
    expect(frame.rows[0]?.processName).toBe("claude");
  });

  it("decodes paused state tag 6, isThrottled flag 0x40, gRPC/WS flags, and busts rowCache on mutation", () => {
    const session = new OchvDecoderSession();
    const base = {
      id: 99,
      state: "paused" as const,
      rowFlags: 0x01 | 0x04 | 0x10 | 0x20 | 0x40,
      mitm: true,
      port: 443,
      status: null,
      scheme: "https",
      method: "POST",
      host: "grpc.internal",
      path: "/demo.v1.Greeter/SayHello",
      contentType: "application/grpc",
      reqBytes: 120,
      resBytes: 0,
      startedAtMs: 1_700_000_000_900,
      durationMs: 10,
      error: null,
      ruleBadge: "Breakpoint",
      processName: "curl (4120)",
    };
    const f1 = session.decode(
      encodeOchvFrame({
        revision: 1,
        totalFlows: 1,
        matchedFlows: 1,
        otherHostsCount: 0,
        offset: 0,
        hostTree: [],
        includeExtV11: true,
        rows: [base],
      }),
    );
    expect(f1.rows[0]?.state).toBe("paused");
    expect(f1.rows[0]?.stateTag).toBe(6);
    expect(f1.rows[0]?.isThrottled).toBe(true);
    expect(f1.rows[0]?.isGrpc).toBe(true);
    expect(f1.rows[0]?.isWebSocket).toBe(true);
    expect(f1.rows[0]?.processName).toBe("curl (4120)");

    // Rewrite/Script mutation changing path or processName MUST invalidate rowCache!
    const f2 = session.decode(
      encodeOchvFrame({
        revision: 2,
        totalFlows: 1,
        matchedFlows: 1,
        otherHostsCount: 0,
        offset: 0,
        hostTree: [],
        includeExtV11: true,
        rows: [{ ...base, path: "/demo.v2.Greeter/SayHello" }],
      }),
    );
    expect(f2.reusedRowCount).toBe(0);
    expect(f2.rows[0]).not.toBe(f1.rows[0]);
    expect(f2.rows[0]?.path).toBe("/demo.v2.Greeter/SayHello");

    const f3 = session.decode(
      encodeOchvFrame({
        revision: 3,
        totalFlows: 1,
        matchedFlows: 1,
        otherHostsCount: 0,
        offset: 0,
        hostTree: [],
        includeExtV11: true,
        rows: [{ ...base, path: "/demo.v2.Greeter/SayHello", processName: "node (9912)" }],
      }),
    );
    expect(f3.reusedRowCount).toBe(0);
    expect(f3.rows[0]?.processName).toBe("node (9912)");
  });
});
