import React, { useMemo } from "react";
import styles from "./viewers.module.css";

// Pure offline ISO/IEC 18004 Byte-mode QR Code Version 3-L (29x29, up to 53 UTF-8 bytes)
// Zero external dependencies or network requests.
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) {
      x ^= 0x11d;
    }
  }
  for (let i = 255; i < 512; i += 1) {
    GF_EXP[i] = GF_EXP[i - 255] ?? 0;
  }
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) {
    return 0;
  }
  return GF_EXP[(GF_LOG[a] ?? 0) + (GF_LOG[b] ?? 0)] ?? 0;
}

function rsGenerator(degree: number): Uint8Array {
  let poly: number[] = [1];
  for (let i = 0; i < degree; i += 1) {
    const next = new Array<number>(poly.length + 1).fill(0);
    const root = GF_EXP[i] ?? 0;
    for (let j = 0; j < poly.length; j += 1) {
      const coeff = poly[j] ?? 0;
      next[j] = (next[j] ?? 0) ^ coeff;
      next[j + 1] = (next[j + 1] ?? 0) ^ gfMul(coeff, root);
    }
    poly = next;
  }
  return Uint8Array.from(poly);
}

function rsEncode(data: Uint8Array, ecCount: number): Uint8Array {
  const gen = rsGenerator(ecCount);
  const rem = new Uint8Array(data.length + ecCount);
  rem.set(data, 0);
  for (let i = 0; i < data.length; i += 1) {
    const factor = rem[i] ?? 0;
    if (factor !== 0) {
      for (let j = 0; j < gen.length; j += 1) {
        rem[i + j] = (rem[i + j] ?? 0) ^ gfMul(gen[j] ?? 0, factor);
      }
    }
  }
  return rem.slice(data.length);
}

function encodeQrVersion3L(text: string): boolean[][] {
  const size = 29;
  const dataBytesCap = 55;
  const ecBytesCap = 15;
  const encoded = new TextEncoder().encode(text).slice(0, 53);

  const bits: number[] = [];
  const pushBits = (val: number, len: number): void => {
    for (let i = len - 1; i >= 0; i -= 1) {
      bits.push((val >> i) & 1);
    }
  };
  pushBits(0b0100, 4); // byte mode
  pushBits(encoded.length, 8);
  for (const b of encoded) {
    pushBits(b, 8);
  }
  pushBits(0, Math.min(4, dataBytesCap * 8 - bits.length));
  while (bits.length % 8 !== 0) {
    bits.push(0);
  }
  const data = new Uint8Array(dataBytesCap);
  let byteIdx = 0;
  for (let i = 0; i < bits.length && byteIdx < dataBytesCap; i += 8) {
    let val = 0;
    for (let j = 0; j < 8; j += 1) {
      val = (val << 1) | (bits[i + j] ?? 0);
    }
    data[byteIdx++] = val;
  }
  let padToggle = true;
  while (byteIdx < dataBytesCap) {
    data[byteIdx++] = padToggle ? 0xec : 0x11;
    padToggle = !padToggle;
  }
  const ec = rsEncode(data, ecBytesCap);
  const fullCodewords = new Uint8Array(data.length + ec.length);
  fullCodewords.set(data, 0);
  fullCodewords.set(ec, data.length);

  const grid: Array<Array<number>> = Array.from({ length: size }, () =>
    new Array<number>(size).fill(-1),
  );
  const setMod = (r: number, c: number, val: boolean): void => {
    const row = grid[r];
    if (row && c >= 0 && c < size) {
      row[c] = val ? 1 : 0;
    }
  };

  const drawFinder = (top: number, left: number): void => {
    for (let r = -1; r <= 7; r += 1) {
      for (let c = -1; c <= 7; c += 1) {
        const rr = top + r;
        const cc = left + c;
        if (rr < 0 || rr >= size || cc < 0 || cc >= size) {
          continue;
        }
        const inside = r >= 0 && r <= 6 && c >= 0 && c <= 6;
        const border = r === 0 || r === 6 || c === 0 || c === 6;
        const center = r >= 2 && r <= 4 && c >= 2 && c <= 4;
        setMod(rr, cc, inside && (border || center));
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Alignment pattern for Version 3 at (22, 22)
  for (let r = -2; r <= 2; r += 1) {
    for (let c = -2; c <= 2; c += 1) {
      const dark = Math.max(Math.abs(r), Math.abs(c)) === 2 || (r === 0 && c === 0);
      setMod(22 + r, 22 + c, dark);
    }
  }

  for (let i = 8; i < size - 8; i += 1) {
    setMod(6, i, i % 2 === 0);
    setMod(i, 6, i % 2 === 0);
  }
  setMod(size - 8, 8, true); // dark module

  // Reserve format info cells (ECC L + Mask 0 -> 111011111000100)
  const formatBits = 0b111011111000100;
  for (let i = 0; i < 15; i += 1) {
    const bit = ((formatBits >> i) & 1) === 1;
    if (i < 6) {
      setMod(i, 8, bit);
    } else if (i < 8) {
      setMod(i + 1, 8, bit);
    } else {
      setMod(size - 15 + i, 8, bit);
    }
    if (i < 8) {
      setMod(8, size - i - 1, bit);
    } else if (i < 9) {
      setMod(8, 15 - i, bit);
    } else {
      setMod(8, 15 - i - 1, bit);
    }
  }

  let bitPtr = 0;
  const totalBits = fullCodewords.length * 8;
  let goingUp = true;
  for (let col = size - 1; col >= 1; col -= 2) {
    if (col === 6) {
      col -= 1;
    }
    for (let step = 0; step < size; step += 1) {
      const r = goingUp ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx += 1) {
        const c = col - dx;
        const row = grid[r];
        if (!row || row[c] !== -1) {
          continue;
        }
        let bit = 0;
        if (bitPtr < totalBits) {
          const cw = fullCodewords[bitPtr >> 3] ?? 0;
          bit = (cw >> (7 - (bitPtr & 7))) & 1;
          bitPtr += 1;
        }
        // Mask 0: (r + c) % 2 == 0
        if ((r + c) % 2 === 0) {
          bit ^= 1;
        }
        row[c] = bit;
      }
    }
    goingUp = !goingUp;
  }

  return grid.map((row) => row.map((v) => v === 1));
}

export interface QrCodeSvgProps {
  value: string;
  size?: number;
}

export const QrCodeSvg: React.FC<QrCodeSvgProps> = ({ value, size = 148 }) => {
  const matrix = useMemo(() => encodeQrVersion3L(value), [value]);
  const modules = matrix.length;
  const quiet = 2;
  const viewBoxSize = modules + quiet * 2;

  return (
    <div className={styles.qrWrap} title={value}>
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${viewBoxSize} ${viewBoxSize}`}
        role="img"
        aria-label={`QR code for ${value}`}
      >
        {matrix.map((row, r) =>
          row.map((dark, c) =>
            dark ? (
              <rect
                key={`${r}-${c}`}
                x={c + quiet}
                y={r + quiet}
                width={1}
                height={1}
                fill="currentColor"
              />
            ) : null,
          ),
        )}
      </svg>
    </div>
  );
};
