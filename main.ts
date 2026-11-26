import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const MAX_BYTES = 1048576; // 1 MiB hard cap
const MAX_DIM = 1024;      // 1024x1024 max pixels

interface ImageMeta {
  format: 'png' | 'jpeg';
  width: number;
  height: number;
  bytes: number;
  sha256: string;
}

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function validatePng(buf: Buffer): Omit<ImageMeta, 'sha256'> {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  if (buf.length < 33 || !buf.subarray(0, 8).equals(sig)) {
    throw new Error('Invalid PNG signature');
  }
  const ihdrLen = buf.readUInt32BE(8);
  const ihdrType = buf.subarray(12, 16).toString('ascii');
  if (ihdrLen !== 13 || ihdrType !== 'IHDR') {
    throw new Error('Missing or malformed IHDR chunk');
  }
  const width = buf.readUInt32BE(16);
  const height = buf.readUInt32BE(20);
  // Walk every chunk through IEND and verify every IEEE 802.3 CRC-32 checksum
  let offset = 8;
  let sawIdat = false;
  let sawIend = false;
  while (offset + 12 <= buf.length) {
    const chunkLen = buf.readUInt32BE(offset);
    const chunkType = buf.subarray(offset + 4, offset + 8).toString('ascii');
    const crcOffset = offset + 8 + chunkLen;
    const nextOffset = crcOffset + 4;
    if (nextOffset > buf.length) {
      throw new Error(`Truncated PNG chunk: ${chunkType}`);
    }
    const expectedCrc = buf.readUInt32BE(crcOffset);
    const actualCrc = crc32(buf.subarray(offset + 4, crcOffset));
    if (actualCrc !== expectedCrc) {
      throw new Error(`PNG CRC-32 mismatch in ${chunkType} chunk`);
    }
    if (chunkType === 'IDAT') sawIdat = true;
    offset = nextOffset;
    if (chunkType === 'IEND') {
      sawIend = true;
      break;
    }
  }
  if (!sawIdat || !sawIend || offset !== buf.length) {
    throw new Error('PNG missing IDAT/IEND or contains trailing bytes');
  }
  return { format: 'png', width, height, bytes: buf.length };
}

function validateJpeg(buf: Buffer): Omit<ImageMeta, 'sha256'> {
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) {
    throw new Error('Invalid JPEG SOI marker');
  }
  if (buf[buf.length - 2] !== 0xff || buf[buf.length - 1] !== 0xd9) {
    throw new Error('Missing JPEG EOI marker');
  }
  let offset = 2;
  let width = 0;
  let height = 0;
  while (offset + 4 <= buf.length) {
    if (buf[offset] !== 0xff) {
      throw new Error(`Malformed JPEG marker at offset ${offset}`);
    }
    while (offset < buf.length && buf[offset] === 0xff) offset++;
    if (offset >= buf.length) break;
    const marker = buf[offset++];
    if (marker === 0xd9 || marker === 0xda) break; // EOI or SOS
    if (marker >= 0xd0 && marker <= 0xd8) continue; // standalone markers
    if (offset + 2 > buf.length) throw new Error('Truncated JPEG segment length');
    const segLen = buf.readUInt16BE(offset);
    if (segLen < 2 || offset + segLen > buf.length) {
      throw new Error('Invalid JPEG segment length');
    }
    const isSof =
      (marker >= 0xc0 && marker <= 0xc3) ||
      (marker >= 0xc5 && marker <= 0xc7) ||
      (marker >= 0xc9 && marker <= 0xcb) ||
      (marker >= 0xcd && marker <= 0xcf);
    if (isSof && segLen >= 7) {
      height = buf.readUInt16BE(offset + 3);
      width = buf.readUInt16BE(offset + 5);
    }
    offset += segLen;
  }
  if (width === 0 || height === 0) {
    throw new Error('JPEG missing SOF dimensions');
  }
  return { format: 'jpeg', width, height, bytes: buf.length };
}

function validateImage(buf: Buffer): ImageMeta {
  if (buf.length === 0 || buf.length > MAX_BYTES) {
    throw new Error(`Image size ${buf.length} bytes out of allowed range (1..${MAX_BYTES})`);
  }
  let base: Omit<ImageMeta, 'sha256'>;
  if (buf[0] === 0x89 && buf[1] === 0x50) {
    base = validatePng(buf);
  } else if (buf[0] === 0xff && buf[1] === 0xd8) {
    base = validateJpeg(buf);
  } else {
    throw new Error('Unsupported image format; expected PNG or JPEG');
  }
  if (base.width < 1 || base.width > MAX_DIM || base.height < 1 || base.height > MAX_DIM) {
    throw new Error(`Image dimensions ${base.width}x${base.height} exceed ${MAX_DIM}x${MAX_DIM}`);
  }
  const sha256 = createHash('sha256').update(buf).digest('hex');
  return { ...base, sha256 };
}

function main(): void {
  const repoDir = dirname(fileURLToPath(import.meta.url));
  const sourcePath = join(repoDir, 'entry.png');
  const outputDir = process.env.MAKEFUN_OUTPUT_DIR ?? '/output';
  const outputPath = join(outputDir, 'entry.png');

  const payload = readFileSync(sourcePath);
  const meta = validateImage(payload);

  mkdirSync(outputDir, { recursive: true });
  writeFileSync(outputPath, payload);

  console.log(
    `Wrote ${outputPath} (${meta.format.toUpperCase()} ${meta.width}x${meta.height}, ${meta.bytes} bytes, sha256=${meta.sha256.slice(0, 12)})`
  );
}

main();
