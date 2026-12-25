import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";

const iconsDir = path.resolve(process.cwd(), "src-tauri", "icons");
fs.mkdirSync(iconsDir, { recursive: true });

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

function renderOpenCharlesRgba(size: number, monochromeTray = false): Buffer {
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

      // Quiet Islands indigo/blue gradient backdrop
      const t = (nx + ny) * 0.5;
      let r = Math.round(28 + t * 24);
      let g = Math.round(52 + t * 52);
      let b = Math.round(118 + t * 92);

      // Subtle inner pulse/ring glyph representing intercepted stream packets
      const dist = Math.hypot(x - center, y - center);
      const onOuterRing = Math.abs(dist - maxR * 0.62) < Math.max(1.4, size * 0.068);
      const onCenterDot = dist < maxR * 0.24;
      const onArcGap = Math.abs(nx - 0.5) < 0.08 && ny < 0.32;
      if ((onOuterRing && !onArcGap) || onCenterDot) {
        r = 245;
        g = 248;
        b = 255;
      }
      // Violet AI accent spark dot (top right inside ring)
      const sparkDist = Math.hypot(nx - 0.69, ny - 0.31);
      if (sparkDist < 0.085) {
        r = 167;
        g = 139;
        b = 250;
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

function writeIcon(filename: string, size: number, tray = false): void {
  const png = encodePngRgba(size, size, renderOpenCharlesRgba(size, tray));
  fs.writeFileSync(path.join(iconsDir, filename), png);
}

writeIcon("32x32.png", 32);
writeIcon("128x128.png", 128);
writeIcon("128x128@2x.png", 256);
writeIcon("icon.png", 512);
writeIcon("tray-icon.png", 32, true);

if (process.platform === "darwin") {
  const iconsetDir = path.join(iconsDir, "OpenCharles.iconset");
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
    const png = encodePngRgba(size, size, renderOpenCharlesRgba(size, false));
    fs.writeFileSync(path.join(iconsetDir, name), png);
  }
  execFileSync("/usr/bin/iconutil", [
    "-c",
    "icns",
    iconsetDir,
    "-o",
    path.join(iconsDir, "icon.icns"),
  ]);
  fs.rmSync(iconsetDir, { recursive: true, force: true });
}

process.stdout.write(`Generated OpenCharles RGBA icons in ${iconsDir}\n`);
