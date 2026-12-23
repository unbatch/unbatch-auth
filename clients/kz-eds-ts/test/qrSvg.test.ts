import { describe, expect, test } from 'bun:test';
import { encodeQrMatrix, qrToSvgPath, qrToSvgString, type QrEccLevel, type QrMatrix } from '../src/qrSvg.js';

// Independent ISO/IEC 18004 table + Reed-Solomon syndrome verifier for QR Versions 1–20 (ECC L & M).
const RS_EC_PER_BLOCK: Record<QrEccLevel, readonly number[]> = {
  L: [-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28],
  M: [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26],
};
const RS_NUM_BLOCKS: Record<QrEccLevel, readonly number[]> = {
  L: [-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8],
  M: [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16],
};

function gfMul(x: number, y: number): number {
  let z = 0;
  for (let i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >>> 7) * 0x11d);
    z ^= ((y >>> i) & 1) * x;
  }
  return z;
}

function alignmentPositions(version: number): number[] {
  if (version === 1) return [];
  const size = version * 4 + 17;
  const numAlign = Math.floor(version / 7) + 2;
  const step = Math.ceil((size - 13) / (numAlign * 2 - 2)) * 2;
  const result = [6];
  for (let pos = size - 7; result.length < numAlign; pos -= step) {
    result.splice(1, 0, pos);
  }
  return result;
}

function buildFunctionMask(version: number, size: number): boolean[][] {
  const isFunc = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
  for (let i = 0; i < size; i++) {
    isFunc[6][i] = true;
    isFunc[i][6] = true;
  }
  for (const [cx, cy] of [
    [3, 3],
    [size - 4, 3],
    [3, size - 4],
  ]) {
    for (let dy = -4; dy <= 4; dy++) {
      for (let dx = -4; dx <= 4; dx++) {
        const x = cx + dx;
        const y = cy + dy;
        if (x >= 0 && x < size && y >= 0 && y < size) isFunc[y][x] = true;
      }
    }
  }
  const align = alignmentPositions(version);
  for (let i = 0; i < align.length; i++) {
    for (let j = 0; j < align.length; j++) {
      if ((i === 0 && j === 0) || (i === 0 && j === align.length - 1) || (i === align.length - 1 && j === 0)) continue;
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) isFunc[align[j] + dy][align[i] + dx] = true;
      }
    }
  }
  // Format info + dark module
  for (let i = 0; i <= 8; i++) {
    isFunc[i][8] = true;
    isFunc[8][i] = true;
  }
  for (let i = 0; i < 8; i++) {
    isFunc[8][size - 1 - i] = true;
    isFunc[size - 1 - i][8] = true;
  }
  // Version info blocks (v >= 7)
  if (version >= 7) {
    for (let i = 0; i < 18; i++) {
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      isFunc[b][a] = true;
      isFunc[a][b] = true;
    }
  }
  return isFunc;
}

function maskBit(mask: number, x: number, y: number): boolean {
  switch (mask) {
    case 0:
      return (x + y) % 2 === 0;
    case 1:
      return y % 2 === 0;
    case 2:
      return x % 3 === 0;
    case 3:
      return (x + y) % 3 === 0;
    case 4:
      return (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0;
    case 5:
      return ((x * y) % 2) + ((x * y) % 3) === 0;
    case 6:
      return (((x * y) % 2) + ((x * y) % 3)) % 2 === 0;
    case 7:
      return (((x + y) % 2) + ((x * y) % 3)) % 2 === 0;
    default:
      throw new Error(`invalid mask ${mask}`);
  }
}

function decodeAndVerifyQr(qr: QrMatrix, expectedText: string) {
  const { version, ecc, size, modules } = qr;
  expect(size).toBe(version * 4 + 17);

  // 1. Read both format info copies, verify BCH(15,5) and consistency.
  let fmt1 = 0;
  for (let i = 0; i <= 5; i++) if (modules[i][8]) fmt1 |= 1 << i;
  if (modules[7][8]) fmt1 |= 1 << 6;
  if (modules[8][8]) fmt1 |= 1 << 7;
  if (modules[8][7]) fmt1 |= 1 << 8;
  for (let i = 9; i < 15; i++) if (modules[8][14 - i]) fmt1 |= 1 << i;

  let fmt2 = 0;
  for (let i = 0; i < 8; i++) if (modules[8][size - 1 - i]) fmt2 |= 1 << i;
  for (let i = 8; i < 15; i++) if (modules[size - 15 + i][8]) fmt2 |= 1 << i;

  expect(fmt1).toBe(fmt2);
  const rawFmt = fmt1 ^ 0x5412;
  const fmtData = rawFmt >>> 10;
  let rem = fmtData;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  expect(((fmtData << 10) | rem)).toBe(rawFmt);

  const decodedEcc: QrEccLevel = (fmtData >>> 3) === 1 ? 'L' : 'M';
  const mask = fmtData & 7;
  expect(decodedEcc).toBe(ecc);

  // 2. Unmask and extract raw interleaved codewords in standard zigzag scan.
  const isFunc = buildFunctionMask(version, size);
  const rawBits: number[] = [];
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      const upward = ((right + 1) & 2) === 0;
      const y = upward ? size - 1 - vert : vert;
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        if (!isFunc[y][x]) {
          const bit = modules[y][x] !== maskBit(mask, x, y) ? 1 : 0;
          rawBits.push(bit);
        }
      }
    }
  }
  const totalCodewords = Math.floor(rawBits.length / 8);
  const codewords = new Uint8Array(totalCodewords);
  for (let i = 0; i < totalCodewords * 8; i++) {
    codewords[i >>> 3] |= rawBits[i] << (7 - (i & 7));
  }

  // 3. De-interleave data + ECC blocks and verify ALL Reed-Solomon syndromes == 0.
  const numBlocks = RS_NUM_BLOCKS[ecc][version];
  const ecLen = RS_EC_PER_BLOCK[ecc][version];
  const numShortBlocks = numBlocks - (totalCodewords % numBlocks);
  const shortBlockTotal = Math.floor(totalCodewords / numBlocks);
  const shortDataLen = shortBlockTotal - ecLen;

  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  for (let b = 0; b < numBlocks; b++) {
    const datLen = shortDataLen + (b < numShortBlocks ? 0 : 1);
    dataBlocks.push(new Uint8Array(datLen));
    ecBlocks.push(new Uint8Array(ecLen));
  }

  let idx = 0;
  for (let i = 0; i < shortDataLen + (numShortBlocks < numBlocks ? 1 : 0); i++) {
    for (let b = 0; b < numBlocks; b++) {
      if (i === shortDataLen && b < numShortBlocks) continue;
      dataBlocks[b][i] = codewords[idx++];
    }
  }
  for (let i = 0; i < ecLen; i++) {
    for (let b = 0; b < numBlocks; b++) {
      ecBlocks[b][i] = codewords[idx++];
    }
  }
  expect(idx).toBe(totalCodewords);

  for (let b = 0; b < numBlocks; b++) {
    const fullBlock = new Uint8Array(dataBlocks[b].length + ecLen);
    fullBlock.set(dataBlocks[b], 0);
    fullBlock.set(ecBlocks[b], dataBlocks[b].length);
    let root = 1;
    for (let j = 0; j < ecLen; j++) {
      let syndrome = 0;
      for (let k = 0; k < fullBlock.length; k++) {
        syndrome = gfMul(syndrome, root) ^ fullBlock[k];
      }
      if (syndrome !== 0) {
        throw new Error(`RS syndrome mismatch: v=${version} ecc=${ecc} block=${b}/${numBlocks} rootIdx=${j} syndrome=${syndrome}`);
      }
      root = gfMul(root, 0x02);
    }
  }

  // 4. Decode Byte-mode payload and assert exact UTF-8 roundtrip.
  const streamBits: number[] = [];
  for (const blk of dataBlocks) {
    for (let i = 0; i < blk.length; i++) {
      for (let bit = 7; bit >= 0; bit--) streamBits.push((blk[i] >>> bit) & 1);
    }
  }
  const readBits = (pos: number, len: number) => {
    let val = 0;
    for (let i = 0; i < len; i++) val = (val << 1) | streamBits[pos + i];
    return val;
  };
  expect(readBits(0, 4)).toBe(0b0100);
  const countBits = version <= 9 ? 8 : 16;
  const byteLen = readBits(4, countBits);
  const decodedBytes = new Uint8Array(byteLen);
  let bitPos = 4 + countBits;
  for (let i = 0; i < byteLen; i++) {
    decodedBytes[i] = readBits(bitPos, 8);
    bitPos += 8;
  }
  expect(new TextDecoder('utf-8', { fatal: true }).decode(decodedBytes)).toBe(expectedText);
}

function maxByteCapacity(version: number, ecc: QrEccLevel): number {
  const size = version * 4 + 17;
  let rawBits = size * size - 192 - 31 - 2 * (size - 16);
  if (version >= 2) {
    const numAlign = Math.floor(version / 7) + 2;
    rawBits -= (numAlign * numAlign - 3) * 25 - (numAlign - 2) * 10;
    if (version >= 7) rawBits -= 36;
  }
  const totalCw = Math.floor(rawBits / 8);
  const dataCw = totalCw - RS_EC_PER_BLOCK[ecc][version] * RS_NUM_BLOCKS[ecc][version];
  const headerBits = 4 + (version <= 9 ? 8 : 16);
  return Math.floor((dataCw * 8 - headerBits) / 8);
}

describe('qrSvg (ISO/IEC 18004 offline encoder)', () => {
  test('encodes short text into Version 1 ECC M with valid finder and timing patterns', () => {
    const qr = encodeQrMatrix('hello');
    expect(qr.version).toBe(1);
    expect(qr.ecc).toBe('M');
    expect(qr.size).toBe(21);
    expect(qr.modules.length).toBe(21);
    expect(qr.modules.every((row) => row.length === 21)).toBe(true);

    // Top-left finder outer border is dark, inner ring is light, 3x3 center is dark.
    expect(qr.modules[0][0]).toBe(true);
    expect(qr.modules[0][6]).toBe(true);
    expect(qr.modules[1][1]).toBe(false);
    expect(qr.modules[3][3]).toBe(true);
    // Separator is light.
    expect(qr.modules[0][7]).toBe(false);
    expect(qr.modules[7][0]).toBe(false);

    // Dark module always set at (8, size - 8).
    expect(qr.modules[qr.size - 8][8]).toBe(true);

    // Timing patterns alternate starting with dark at index 8.
    for (let i = 8; i < qr.size - 8; i++) {
      expect(qr.modules[6][i]).toBe(i % 2 === 0);
      expect(qr.modules[i][6]).toBe(i % 2 === 0);
    }
  });

  test('encodes typical eGov Mobile deep-link URI and produces deterministic SVG path', () => {
    const uri = 'mobileSign:https://auth.example.kz/auth/kz/egov-qr/550e8400-e29b-41d4-a716-446655440000/meta';
    const first = qrToSvgPath(uri, 4);
    const second = qrToSvgPath(uri, 4);

    expect(first).toEqual(second);
    expect(first.version).toBeGreaterThanOrEqual(4);
    expect(first.viewBoxSize).toBe(first.size + 8);
    expect(first.path.startsWith('M4,4')).toBe(true);
    expect(first.path).toContain('h7v1h-7z');
  });

  test('handles version >= 7 with version info blocks and UTF-8 payloads', () => {
    const payload = 'https://auth.example.kz/запрос/' + 'a'.repeat(180);
    const qr = encodeQrMatrix(payload);
    expect(qr.version).toBeGreaterThanOrEqual(7);
    expect(qr.size).toBe(qr.version * 4 + 17);
  });

  test('falls back from ECC M to ECC L for very long payloads and throws when exceeding v20', () => {
    // Version 20 ECC M byte capacity is 666 bytes; ECC L is 858 bytes.
    const longPayload = 'x'.repeat(750);
    const qr = encodeQrMatrix(longPayload);
    expect(qr.version).toBeLessThanOrEqual(20);
    expect(qr.ecc).toBe('L');

    expect(() => encodeQrMatrix('x'.repeat(1200))).toThrow('QR payload too long');
  });

  test('qrToSvgString renders valid standalone SVG markup', () => {
    const svg = qrToSvgString('mobileSign:https://example.kz/auth/kz/egov-qr/1/meta', {
      border: 2,
      darkColor: '#111111',
      lightColor: '#fafafa',
    });
    expect(svg.startsWith('<svg xmlns="http://www.w3.org/2000/svg"')).toBe(true);
    expect(svg.endsWith('</svg>')).toBe(true);
    expect(svg).toContain('fill="#fafafa"');
    expect(svg).toContain('fill="#111111"');
  });

  test('passes full Reed-Solomon syndrome verification for every Version 1–20 across ECC M and ECC L', () => {
    for (const ecc of ['M', 'L'] as const) {
      for (let version = 1; version <= 20; version++) {
        const cap = maxByteCapacity(version, ecc);
        const prefix = `v${version}-${ecc}:`;
        const payload = prefix + 'Q'.repeat(Math.max(0, cap - prefix.length));
        const qr = encodeQrMatrix(payload, ecc);
        expect(qr.version).toBe(version);
        expect(qr.ecc).toBe(ecc);
        decodeAndVerifyQr(qr, payload);
      }
    }
  });

  test('passes Reed-Solomon syndrome verification on realistic long mobileSign URIs (>= 123 bytes)', () => {
    const uris = [
      `mobileSign:https://auth.enterprise-bi.gov.kz/api/v1/auth/kz/egov-qr/550e8400-e29b-41d4-a716-446655440000/meta?t=${'a'.repeat(16)}`,
      `mobileSign:https://analytics.very-long-enterprise-domain.example.kz/api/v1/auth/kz/egov-qr/${'b'.repeat(90)}/meta`,
      `mobileSign:https://auth.example.kz/api/v1/auth/kz/egov-qr/${'c'.repeat(240)}/meta`,
      `mobileSign:https://auth.example.kz/api/v1/auth/kz/egov-qr/${'d'.repeat(680)}/meta`,
    ];
    for (const uri of uris) {
      expect(new TextEncoder().encode(uri).length).toBeGreaterThanOrEqual(123);
      const qr = encodeQrMatrix(uri);
      decodeAndVerifyQr(qr, uri);
    }
  });
});
