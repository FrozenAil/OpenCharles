import { useVirtualizer } from "@tanstack/react-virtual";
import React, { useEffect, useRef, useState } from "react";
import { buildHexAsync, type HexLine } from "../platform/payloadClient";
import styles from "./viewers.module.css";

export interface HexViewerProps {
  bytes: Uint8Array;
  baseOffset?: number;
}

export const HexViewer: React.FC<HexViewerProps> = ({ bytes, baseOffset = 0 }) => {
  const scrollRef = useRef<HTMLDivElement>(null);
  const [lines, setLines] = useState<HexLine[]>([]);

  useEffect(() => {
    let active = true;
    void buildHexAsync(bytes, baseOffset).then((next) => {
      if (active) {
        setLines(next);
      }
    });
    return () => {
      active = false;
    };
  }, [bytes, baseOffset]);

  const virtualizer = useVirtualizer({
    count: lines.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => 20,
    overscan: 24,
  });

  return (
    <div ref={scrollRef} className={styles.hexRoot}>
      <div
        style={{
          height: `${virtualizer.getTotalSize()}px`,
          width: "100%",
          position: "relative",
        }}
      >
        {virtualizer.getVirtualItems().map((item) => {
          const line = lines[item.index];
          if (!line) {
            return null;
          }
          return (
            <div
              key={item.index}
              className={styles.hexRow}
              style={{ transform: `translateY(${item.start}px)` }}
            >
              <span className={styles.hexOffset}>{line.offsetHex}</span>
              <span className={styles.hexBytes}>{line.hexBytes}</span>
              <span className={styles.hexAscii}>{line.ascii}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
};
