// Zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, Versions 1–20, ECC M with L fallback)
// producing crisp SVG paths for eGov Mobile QR authentication in air-gapped deployments.

export type QrEccLevel = 'L' | 'M';

const ECC_FORMAT_BITS: Record<QrEccLevel, number> = {
  L: 1,
  M: 0,
};

// Index = version (1..20), value = EC codewords per block.
const EC_CODEWORDS_PER_BLOCK: Record<QrEccLevel, readonly number[]> = {
  L: [-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28],
  M: [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26],
};

// Index = version (1..20), value = number of error correction blocks.
const NUM_EC_BLOCKS: Record<QrEccLevel, readonly number[]> = {
  L: [-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8],
  M: [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16],
};

const MAX_VERSION = 20;

export interface QrMatrix {
  version: number;
  ecc: QrEccLevel;
  size: number;
  modules: boolean[][];
}

export interface QrSvgPath {
  viewBoxSize: number;
  path: string;
  version: number;
  size: number;
}

function getAlignmentPositions(version: number): number[] {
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

function getTotalRawBits(version: number): number {
  const size = version * 4 + 17;
  let result = size * size - 192 - 31 - 2 * (size - 16);
  if (version >= 2) {
    const numAlign = Math.floor(version / 7) + 2;
    result -= (numAlign * numAlign - 3) * 25 - (numAlign - 2) * 10;
    if (version >= 7) result -= 36;
  }
  return result;
}

function getNumDataCodewords(version: number, ecc: QrEccLevel): number {
  const totalCodewords = Math.floor(getTotalRawBits(version) / 8);
  return totalCodewords - EC_CODEWORDS_PER_BLOCK[ecc][version] * NUM_EC_BLOCKS[ecc][version];
}

function gfMul(x: number, y: number): number {
  let z = 0;
  for (let i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >>> 7) * 0x11d);
    z ^= ((y >>> i) & 1) * x;
  }
  return z;
}

function rsComputeDivisor(degree: number): Uint8Array {
  const result = new Uint8Array(degree);
  result[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < degree; j++) {
      result[j] = gfMul(result[j], root);
      if (j + 1 < degree) result[j] ^= result[j + 1];
    }
    root = gfMul(root, 0x02);
  }
  return result;
}

function rsComputeRemainder(data: Uint8Array, divisor: Uint8Array): Uint8Array {
  const result = new Uint8Array(divisor.length);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ result[0];
    result.copyWithin(0, 1);
    result[divisor.length - 1] = 0;
    for (let j = 0; j < divisor.length; j++) {
      result[j] ^= gfMul(divisor[j], factor);
    }
  }
  return result;
}

function appendBits(buf: number[], value: number, len: number) {
  for (let i = len - 1; i >= 0; i--) {
    buf.push((value >>> i) & 1);
  }
}

function chooseVersionAndEcc(byteLen: number, forcedEcc?: QrEccLevel): { version: number; ecc: QrEccLevel } {
  // Prefer ECC M (15% recovery) for robust mobile scanning; fall back to L for very long URIs.
  const levels: readonly QrEccLevel[] = forcedEcc ? [forcedEcc] : ['M', 'L'];
  for (const ecc of levels) {
    for (let v = 1; v <= MAX_VERSION; v++) {
      const countBits = v <= 9 ? 8 : 16;
      const neededBits = 4 + countBits + byteLen * 8;
      const capacityBits = getNumDataCodewords(v, ecc) * 8;
      if (neededBits <= capacityBits) return { version: v, ecc };
    }
  }
  throw new Error('QR payload too long');
}

function encodeCodewords(bytes: Uint8Array, version: number, ecc: QrEccLevel): Uint8Array {
  const dataCap = getNumDataCodewords(version, ecc);
  const dataCapBits = dataCap * 8;
  const bits: number[] = [];

  // Byte mode indicator (0100) + character count + raw UTF-8 bytes
  appendBits(bits, 0b0100, 4);
  appendBits(bits, bytes.length, version <= 9 ? 8 : 16);
  for (let i = 0; i < bytes.length; i++) appendBits(bits, bytes[i], 8);

  // Terminator (up to 4 zero bits) and byte alignment
  appendBits(bits, 0, Math.min(4, dataCapBits - bits.length));
  appendBits(bits, 0, (8 - (bits.length % 8)) % 8);

  // Alternating pad bytes (0xEC, 0x11)
  for (let padByte = 0xec; bits.length < dataCapBits; padByte ^= 0xec ^ 0x11) {
    appendBits(bits, padByte, 8);
  }

  const dataBytes = new Uint8Array(dataCap);
  for (let i = 0; i < bits.length; i++) {
    dataBytes[i >>> 3] |= bits[i] << (7 - (i & 7));
  }

  // Split into RS blocks and interleave data + ECC codewords.
  const totalCodewords = Math.floor(getTotalRawBits(version) / 8);
  const numBlocks = NUM_EC_BLOCKS[ecc][version];
  const ecLen = EC_CODEWORDS_PER_BLOCK[ecc][version];
  const numShortBlocks = numBlocks - (totalCodewords % numBlocks);
  const shortBlockTotal = Math.floor(totalCodewords / numBlocks);

  const divisor = rsComputeDivisor(ecLen);
  const blocks: Uint8Array[] = [];
  let offset = 0;
  for (let b = 0; b < numBlocks; b++) {
    const datLen = shortBlockTotal - ecLen + (b < numShortBlocks ? 0 : 1);
    const dat = dataBytes.subarray(offset, offset + datLen);
    offset += datLen;
    const ec = rsComputeRemainder(dat, divisor);
    const block = new Uint8Array(shortBlockTotal + 1);
    block.set(dat, 0);
    if (b < numShortBlocks) {
      block.set(ec, datLen + 1); // sentinel slot at datLen skipped during interleave
    } else {
      block.set(ec, datLen);
    }
    blocks.push(block);
  }

  const result = new Uint8Array(totalCodewords);
  let out = 0;
  const maxDataLen = shortBlockTotal - ecLen + (numShortBlocks < numBlocks ? 1 : 0);
  for (let i = 0; i < maxDataLen; i++) {
    for (let b = 0; b < numBlocks; b++) {
      if (i === shortBlockTotal - ecLen && b < numShortBlocks) continue;
      result[out++] = blocks[b][i];
    }
  }
  const ecStart = shortBlockTotal - ecLen + 1;
  for (let i = 0; i < ecLen; i++) {
    for (let b = 0; b < numBlocks; b++) {
      result[out++] = blocks[b][ecStart + i];
    }
  }
  return result;
}

function applyMask(modules: boolean[][], isFunc: boolean[][], mask: number) {
  const size = modules.length;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if (isFunc[y][x]) continue;
      let invert = false;
      switch (mask) {
        case 0:
          invert = (x + y) % 2 === 0;
          break;
        case 1:
          invert = y % 2 === 0;
          break;
        case 2:
          invert = x % 3 === 0;
          break;
        case 3:
          invert = (x + y) % 3 === 0;
          break;
        case 4:
          invert = (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0;
          break;
        case 5:
          invert = ((x * y) % 2) + ((x * y) % 3) === 0;
          break;
        case 6:
          invert = (((x * y) % 2) + ((x * y) % 3)) % 2 === 0;
          break;
        case 7:
          invert = (((x + y) % 2) + ((x * y) % 3)) % 2 === 0;
          break;
      }
      if (invert) modules[y][x] = !modules[y][x];
    }
  }
}

function drawFormatBits(modules: boolean[][], isFunc: boolean[][], ecc: QrEccLevel, mask: number) {
  const size = modules.length;
  const data = (ECC_FORMAT_BITS[ecc] << 3) | mask;
  let rem = data;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  const bits = ((data << 10) | rem) ^ 0x5412;

  const set = (x: number, y: number, dark: boolean) => {
    modules[y][x] = dark;
    isFunc[y][x] = true;
  };

  for (let i = 0; i <= 5; i++) set(8, i, ((bits >>> i) & 1) !== 0);
  set(8, 7, ((bits >>> 6) & 1) !== 0);
  set(8, 8, ((bits >>> 7) & 1) !== 0);
  set(7, 8, ((bits >>> 8) & 1) !== 0);
  for (let i = 9; i < 15; i++) set(14 - i, 8, ((bits >>> i) & 1) !== 0);

  for (let i = 0; i < 8; i++) set(size - 1 - i, 8, ((bits >>> i) & 1) !== 0);
  for (let i = 8; i < 15; i++) set(8, size - 15 + i, ((bits >>> i) & 1) !== 0);
  set(8, size - 8, true); // dark module
}

function penaltyScore(modules: boolean[][]): number {
  const size = modules.length;
  let penalty = 0;

  // Rule 1: adjacent modules in row/column with same color
  for (let y = 0; y < size; y++) {
    let runColor = false;
    let runLen = 0;
    for (let x = 0; x < size; x++) {
      if (modules[y][x] === runColor) {
        runLen += 1;
        if (runLen === 5) penalty += 3;
        else if (runLen > 5) penalty += 1;
      } else {
        runColor = modules[y][x];
        runLen = 1;
      }
    }
  }
  for (let x = 0; x < size; x++) {
    let runColor = false;
    let runLen = 0;
    for (let y = 0; y < size; y++) {
      if (modules[y][x] === runColor) {
        runLen += 1;
        if (runLen === 5) penalty += 3;
        else if (runLen > 5) penalty += 1;
      } else {
        runColor = modules[y][x];
        runLen = 1;
      }
    }
  }

  // Rule 2: 2x2 blocks of same color
  for (let y = 0; y < size - 1; y++) {
    for (let x = 0; x < size - 1; x++) {
      const c = modules[y][x];
      if (c === modules[y][x + 1] && c === modules[y + 1][x] && c === modules[y + 1][x + 1]) {
        penalty += 3;
      }
    }
  }

  // Rule 3: finder-like 1:1:3:1:1 patterns
  const finderLike = (arr: boolean[]): number => {
    let hits = 0;
    for (let i = 0; i <= arr.length - 11; i++) {
      const a =
        arr[i] &&
        !arr[i + 1] &&
        arr[i + 2] &&
        arr[i + 3] &&
        arr[i + 4] &&
        !arr[i + 5] &&
        arr[i + 6] &&
        !arr[i + 7] &&
        !arr[i + 8] &&
        !arr[i + 9] &&
        !arr[i + 10];
      const b =
        !arr[i] &&
        !arr[i + 1] &&
        !arr[i + 2] &&
        !arr[i + 3] &&
        arr[i + 4] &&
        !arr[i + 5] &&
        arr[i + 6] &&
        arr[i + 7] &&
        arr[i + 8] &&
        !arr[i + 9] &&
        arr[i + 10];
      if (a || b) hits += 1;
    }
    return hits * 40;
  };
  for (let y = 0; y < size; y++) penalty += finderLike(modules[y]);
  const col = new Array<boolean>(size);
  for (let x = 0; x < size; x++) {
    for (let y = 0; y < size; y++) col[y] = modules[y][x];
    penalty += finderLike(col);
  }

  // Rule 4: balance of dark modules
  let dark = 0;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if (modules[y][x]) dark += 1;
    }
  }
  const k = Math.ceil(Math.abs(dark * 20 - size * size * 10) / (size * size)) - 1;
  penalty += Math.max(0, k) * 10;

  return penalty;
}

/** Encode a UTF-8 string into a standard ISO/IEC 18004 QR matrix. */
export function encodeQrMatrix(text: string, forcedEcc?: QrEccLevel): QrMatrix {
  const bytes = new TextEncoder().encode(text);
  const { version, ecc } = chooseVersionAndEcc(bytes.length, forcedEcc);
  const size = version * 4 + 17;
  const modules: boolean[][] = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
  const isFunc: boolean[][] = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));

  const setFunc = (x: number, y: number, dark: boolean) => {
    modules[y][x] = dark;
    isFunc[y][x] = true;
  };

  // Timing patterns
  for (let i = 0; i < size; i++) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  // Finder patterns + separators
  const drawFinder = (cx: number, cy: number) => {
    for (let dy = -4; dy <= 4; dy++) {
      for (let dx = -4; dx <= 4; dx++) {
        const x = cx + dx;
        const y = cy + dy;
        if (x < 0 || x >= size || y < 0 || y >= size) continue;
        const dist = Math.max(Math.abs(dx), Math.abs(dy));
        setFunc(x, y, dist !== 2 && dist !== 4);
      }
    }
  };
  drawFinder(3, 3);
  drawFinder(size - 4, 3);
  drawFinder(3, size - 4);

  // Alignment patterns
  const alignPos = getAlignmentPositions(version);
  for (let i = 0; i < alignPos.length; i++) {
    for (let j = 0; j < alignPos.length; j++) {
      if ((i === 0 && j === 0) || (i === 0 && j === alignPos.length - 1) || (i === alignPos.length - 1 && j === 0)) {
        continue;
      }
      const cx = alignPos[i];
      const cy = alignPos[j];
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) {
          setFunc(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
        }
      }
    }
  }

  // Reserve format info cells (mask 0 placeholder)
  drawFormatBits(modules, isFunc, ecc, 0);

  // Version info blocks (versions 7+)
  if (version >= 7) {
    let rem = version;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    const vBits = (version << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const dark = ((vBits >>> i) & 1) !== 0;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFunc(a, b, dark);
      setFunc(b, a, dark);
    }
  }

  // Place data + ECC codewords in standard zigzag scan
  const codewords = encodeCodewords(bytes, version, ecc);
  const totalBits = codewords.length * 8;
  let bitIdx = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      const upward = ((right + 1) & 2) === 0;
      const y = upward ? size - 1 - vert : vert;
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        if (!isFunc[y][x]) {
          const dark = bitIdx < totalBits && ((codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) !== 0;
          modules[y][x] = dark;
          bitIdx += 1;
        }
      }
    }
  }

  // Pick the optimal mask (0..7) by ISO/IEC 18004 penalty score
  let bestMask = 0;
  let bestPenalty = Number.POSITIVE_INFINITY;
  for (let mask = 0; mask < 8; mask++) {
    applyMask(modules, isFunc, mask);
    drawFormatBits(modules, isFunc, ecc, mask);
    const score = penaltyScore(modules);
    if (score < bestPenalty) {
      bestPenalty = score;
      bestMask = mask;
    }
    applyMask(modules, isFunc, mask); // undo
  }
  applyMask(modules, isFunc, bestMask);
  drawFormatBits(modules, isFunc, ecc, bestMask);

  return { version, ecc, size, modules };
}

/** Convert a QR matrix into an SVG `<path d="..." />` string and viewBox size (including quiet zone). */
export function qrToSvgPath(text: string, border = 4): QrSvgPath {
  const qr = encodeQrMatrix(text);
  const parts: string[] = [];
  for (let y = 0; y < qr.size; y++) {
    let x = 0;
    while (x < qr.size) {
      if (!qr.modules[y][x]) {
        x += 1;
        continue;
      }
      let run = 1;
      while (x + run < qr.size && qr.modules[y][x + run]) run += 1;
      parts.push(`M${x + border},${y + border}h${run}v1h-${run}z`);
      x += run;
    }
  }
  return {
    viewBoxSize: qr.size + border * 2,
    path: parts.join(''),
    version: qr.version,
    size: qr.size,
  };
}

/** Render a standalone crisp SVG string for `text` suitable for `<img>` data URIs or inline mounting. */
export function qrToSvgString(
  text: string,
  opts: { border?: number; darkColor?: string; lightColor?: string } = {},
): string {
  const { border = 4, darkColor = '#000000', lightColor = '#ffffff' } = opts;
  const { viewBoxSize, path } = qrToSvgPath(text, border);
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${viewBoxSize} ${viewBoxSize}" shape-rendering="crispEdges">` +
    `<rect width="100%" height="100%" fill="${lightColor}"/>` +
    `<path d="${path}" fill="${darkColor}"/>` +
    `</svg>`
  );
}
