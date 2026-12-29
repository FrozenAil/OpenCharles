import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";

export interface GenIconsOptions {
  outDir?: string;
  grayscale?: boolean;
}

export interface GenIconsResult {
  outDir: string;
  grayscale: boolean;
  files: string[];
}

export interface RenderIconOptions {
  monochromeTray?: boolean;
  grayscale?: boolean;
}

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    const byte = buf[i] ?? 0;
    c ^= byte;
    for (let k = 0; k < 8; k += 1) {
      c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type: string, data: Buffer): Buffer {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, "ascii");
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

export function renderOpenCharlesRgba(size: number, options: RenderIconOptions = {}): Buffer {
  const monochromeTray = options.monochromeTray ?? false;
  const grayscale = options.grayscale ?? false;
  const rgba = Buffer.alloc(size * size * 4);
  const center = (size - 1) / 2;
  const maxR = size * 0.44;
  const cornerR = size * 0.22;

  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      const idx = (y * size + x) * 4;
      const nx = x / size;
      const ny = y / size;

      if (monochromeTray) {
        const dx = x - center;
        const dy = y - center;
        const dist = Math.hypot(dx, dy);
        const ring = Math.abs(dist - size * 0.31) < Math.max(1.2, size * 0.085);
        const dot = dist < size * 0.14;
        if (ring || dot) {
          rgba[idx] = 24;
          rgba[idx + 1] = 28;
          rgba[idx + 2] = 36;
          rgba[idx + 3] = 255;
        }
        continue;
      }

      // Rounded squircle mask
      const bx = Math.max(0, Math.abs(x - center) - (size * 0.44 - cornerR));
      const by = Math.max(0, Math.abs(y - center) - (size * 0.44 - cornerR));
      const sdf = Math.hypot(bx, by) - cornerR;
      if (sdf > 0.75) {
        continue;
      }
      const alpha = sdf < -0.5 ? 1 : Math.max(0, Math.min(1, 0.75 - sdf));

      const t = (nx + ny) * 0.5;
      let r: number;
      let g: number;
      let b: number;
      if (grayscale) {
        // Graphite neutral grayscale gradient (#2a2e36 -> #4b5260) for dogfood builds
        r = Math.round(42 + t * (75 - 42));
        g = Math.round(46 + t * (82 - 46));
        b = Math.round(54 + t * (96 - 54));
      } else {
        // Quiet Islands indigo/blue gradient backdrop
        r = Math.round(28 + t * 24);
        g = Math.round(52 + t * 52);
        b = Math.round(118 + t * 92);
      }

      // Subtle inner pulse/ring glyph representing intercepted stream packets
      const dist = Math.hypot(x - center, y - center);
      const onOuterRing = Math.abs(dist - maxR * 0.62) < Math.max(1.4, size * 0.068);
      const onCenterDot = dist < maxR * 0.24;
      const onArcGap = Math.abs(nx - 0.5) < 0.08 && ny < 0.32;
      if ((onOuterRing && !onArcGap) || onCenterDot) {
        if (grayscale) {
          // Mist white (#f0f2f5)
          r = 240;
          g = 242;
          b = 245;
        } else {
          r = 245;
          g = 248;
          b = 255;
        }
      }

      // AI accent spark dot (top right inside ring)
      const sparkDist = Math.hypot(nx - 0.69, ny - 0.31);
      if (sparkDist < 0.085) {
        if (grayscale) {
          // Cool silver gray (#a0a8b4)
          r = 160;
          g = 168;
          b = 180;
        } else {
          r = 167;
          g = 139;
          b = 250;
        }
      }

      rgba[idx] = r;
      rgba[idx + 1] = g;
      rgba[idx + 2] = b;
      rgba[idx + 3] = Math.round(alpha * 255);
    }
  }
  return rgba;
}

function encodePngRgba(width: number, height: number, rgba: Buffer): Buffer {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA color type 6
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y += 1) {
    raw[y * (stride + 1)] = 0;
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }
  const idat = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    sig,
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", idat),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

function encodeIcoFromPngs(frames: ReadonlyArray<{ size: number; data: Buffer }>): Buffer {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(frames.length, 4);

  const dirEntries: Buffer[] = [];
  let offset = 6 + frames.length * 16;
  for (const frame of frames) {
    const entry = Buffer.alloc(16);
    entry[0] = frame.size >= 256 ? 0 : frame.size;
    entry[1] = frame.size >= 256 ? 0 : frame.size;
    entry[2] = 0;
    entry[3] = 0;
    entry.writeUInt16LE(1, 4);
    entry.writeUInt16LE(32, 6);
    entry.writeUInt32LE(frame.data.length, 8);
    entry.writeUInt32LE(offset, 12);
    dirEntries.push(entry);
    offset += frame.data.length;
  }
  return Buffer.concat([header, ...dirEntries, ...frames.map((f) => f.data)]);
}

export function generateIcons(options: GenIconsOptions = {}): GenIconsResult {
  const outDir = path.resolve(options.outDir ?? path.resolve(process.cwd(), "src-tauri", "icons"));
  const grayscale = options.grayscale ?? false;
  fs.mkdirSync(outDir, { recursive: true });

  const files: string[] = [];
  const writeIcon = (filename: string, size: number, monochromeTray = false): void => {
    const png = encodePngRgba(
      size,
      size,
      renderOpenCharlesRgba(size, { monochromeTray, grayscale }),
    );
    fs.writeFileSync(path.join(outDir, filename), png);
    files.push(filename);
  };

  writeIcon("32x32.png", 32);
  writeIcon("128x128.png", 128);
  writeIcon("128x128@2x.png", 256);
  writeIcon("icon.png", 512);
  writeIcon("tray-icon.png", 32, true);

  const icoFrames = [16, 32, 48, 256].map((size) => ({
    size,
    data: encodePngRgba(size, size, renderOpenCharlesRgba(size, { grayscale })),
  }));
  fs.writeFileSync(path.join(outDir, "icon.ico"), encodeIcoFromPngs(icoFrames));
  files.push("icon.ico");

  if (process.platform === "darwin") {
    const iconsetDir = path.join(outDir, "OpenCharles.iconset");
    fs.rmSync(iconsetDir, { recursive: true, force: true });
    fs.mkdirSync(iconsetDir, { recursive: true });
    const sizes: ReadonlyArray<readonly [string, number]> = [
      ["icon_16x16.png", 16],
      ["icon_16x16@2x.png", 32],
      ["icon_32x32.png", 32],
      ["icon_32x32@2x.png", 64],
      ["icon_128x128.png", 128],
      ["icon_128x128@2x.png", 256],
      ["icon_256x256.png", 256],
      ["icon_256x256@2x.png", 512],
      ["icon_512x512.png", 512],
      ["icon_512x512@2x.png", 1024],
    ];
    for (const [name, size] of sizes) {
      const png = encodePngRgba(size, size, renderOpenCharlesRgba(size, { grayscale }));
      fs.writeFileSync(path.join(iconsetDir, name), png);
    }
    execFileSync("/usr/bin/iconutil", [
      "-c",
      "icns",
      iconsetDir,
      "-o",
      path.join(outDir, "icon.icns"),
    ]);
    fs.rmSync(iconsetDir, { recursive: true, force: true });
    files.push("icon.icns");
  }

  return { outDir, grayscale, files };
}

function parseCliArgs(argv: string[]): GenIconsOptions {
  const options: GenIconsOptions = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--grayscale") {
      options.grayscale = true;
    } else if (arg === "--out-dir") {
      const next = argv[i + 1];
      if (!next) {
        throw new Error("--out-dir requires a directory path");
      }
      options.outDir = next;
      i += 1;
    } else if (arg?.startsWith("--out-dir=")) {
      options.outDir = arg.slice("--out-dir=".length);
    }
  }
  return options;
}

const isMain =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]).endsWith(path.join("scripts", "gen-icons.ts"));

if (isMain) {
  const opts = parseCliArgs(process.argv.slice(2));
  const result = generateIcons(opts);
  const label = result.grayscale ? "grayscale" : "color";
  process.stdout.write(`Generated OpenCharles ${label} icons in ${result.outDir}\n`);
}
