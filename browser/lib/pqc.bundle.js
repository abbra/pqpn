// node_modules/mlkem/esm/src/errors.js
var MlKemError = class extends Error {
  constructor(e) {
    let message;
    if (e instanceof Error) {
      message = e.message;
    } else if (typeof e === "string") {
      message = e;
    } else {
      message = "";
    }
    super(message);
    this.name = this.constructor.name;
  }
};

// node_modules/mlkem/esm/src/sha3/keccak.js
var typedArrayLength = /* @__PURE__ */ (() => Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), "length").get)();
var SHA3_IOTA_LO = /* @__PURE__ */ iota(false);
var SHA3_IOTA_HI = /* @__PURE__ */ iota(true);
function iota(high) {
  const out = new Uint32Array(24);
  for (let round = 0, R = 1; round < 24; round++) {
    for (let j = 0; j < 7; j++) {
      R = (R << 1 ^ (R >> 7) * 113) % 256;
      if (R & 2) {
        if (j < 6) {
          if (!high)
            out[round] ^= 1 << (1 << j) - 1;
        } else if (high) {
          out[round] ^= 1 << 31;
        }
      }
    }
  }
  return out;
}
var KECCAK_T = /* @__PURE__ */ new Uint32Array(50);
function keccakP(s, rounds = 24) {
  if ((rounds & 1) !== 0) {
    throw new Error("the number of rounds must be even");
  }
  const T = KECCAK_T;
  for (let round = 24 - rounds; round < 24; round += 2) {
    {
      const c0l = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40];
      const c0h = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
      const c1l = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42];
      const c1h = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
      const c2l = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44];
      const c2h = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
      const c3l = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46];
      const c3h = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
      const c4l = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48];
      const c4h = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];
      const d0l = c4l ^ (c1l << 1 | c1h >>> 31);
      const d0h = c4h ^ (c1h << 1 | c1l >>> 31);
      const d1l = c0l ^ (c2l << 1 | c2h >>> 31);
      const d1h = c0h ^ (c2h << 1 | c2l >>> 31);
      const d2l = c1l ^ (c3l << 1 | c3h >>> 31);
      const d2h = c1h ^ (c3h << 1 | c3l >>> 31);
      const d3l = c2l ^ (c4l << 1 | c4h >>> 31);
      const d3h = c2h ^ (c4h << 1 | c4l >>> 31);
      const d4l = c3l ^ (c0l << 1 | c0h >>> 31);
      const d4h = c3h ^ (c0h << 1 | c0l >>> 31);
      {
        const t0l = s[0] ^ d0l, t0h = s[1] ^ d0h;
        const b0l = t0l, b0h = t0h;
        const t1l = s[12] ^ d1l, t1h = s[13] ^ d1h;
        const b1l = t1h << 12 | t1l >>> 20, b1h = t1l << 12 | t1h >>> 20;
        const t2l = s[24] ^ d2l, t2h = s[25] ^ d2h;
        const b2l = t2h << 11 | t2l >>> 21, b2h = t2l << 11 | t2h >>> 21;
        const t3l = s[36] ^ d3l, t3h = s[37] ^ d3h;
        const b3l = t3l << 21 | t3h >>> 11, b3h = t3h << 21 | t3l >>> 11;
        const t4l = s[48] ^ d4l, t4h = s[49] ^ d4h;
        const b4l = t4l << 14 | t4h >>> 18, b4h = t4h << 14 | t4l >>> 18;
        T[0] = b0l ^ ~b1l & b2l ^ SHA3_IOTA_LO[round];
        T[1] = b0h ^ ~b1h & b2h ^ SHA3_IOTA_HI[round];
        T[2] = b1l ^ ~b2l & b3l;
        T[3] = b1h ^ ~b2h & b3h;
        T[4] = b2l ^ ~b3l & b4l;
        T[5] = b2h ^ ~b3h & b4h;
        T[6] = b3l ^ ~b4l & b0l;
        T[7] = b3h ^ ~b4h & b0h;
        T[8] = b4l ^ ~b0l & b1l;
        T[9] = b4h ^ ~b0h & b1h;
      }
      {
        const t0l = s[6] ^ d3l, t0h = s[7] ^ d3h;
        const b0l = t0l << 28 | t0h >>> 4, b0h = t0h << 28 | t0l >>> 4;
        const t1l = s[18] ^ d4l, t1h = s[19] ^ d4h;
        const b1l = t1l << 20 | t1h >>> 12, b1h = t1h << 20 | t1l >>> 12;
        const t2l = s[20] ^ d0l, t2h = s[21] ^ d0h;
        const b2l = t2l << 3 | t2h >>> 29, b2h = t2h << 3 | t2l >>> 29;
        const t3l = s[32] ^ d1l, t3h = s[33] ^ d1h;
        const b3l = t3h << 13 | t3l >>> 19, b3h = t3l << 13 | t3h >>> 19;
        const t4l = s[44] ^ d2l, t4h = s[45] ^ d2h;
        const b4l = t4h << 29 | t4l >>> 3, b4h = t4l << 29 | t4h >>> 3;
        T[10] = b0l ^ ~b1l & b2l;
        T[11] = b0h ^ ~b1h & b2h;
        T[12] = b1l ^ ~b2l & b3l;
        T[13] = b1h ^ ~b2h & b3h;
        T[14] = b2l ^ ~b3l & b4l;
        T[15] = b2h ^ ~b3h & b4h;
        T[16] = b3l ^ ~b4l & b0l;
        T[17] = b3h ^ ~b4h & b0h;
        T[18] = b4l ^ ~b0l & b1l;
        T[19] = b4h ^ ~b0h & b1h;
      }
      {
        const t0l = s[2] ^ d1l, t0h = s[3] ^ d1h;
        const b0l = t0l << 1 | t0h >>> 31, b0h = t0h << 1 | t0l >>> 31;
        const t1l = s[14] ^ d2l, t1h = s[15] ^ d2h;
        const b1l = t1l << 6 | t1h >>> 26, b1h = t1h << 6 | t1l >>> 26;
        const t2l = s[26] ^ d3l, t2h = s[27] ^ d3h;
        const b2l = t2l << 25 | t2h >>> 7, b2h = t2h << 25 | t2l >>> 7;
        const t3l = s[38] ^ d4l, t3h = s[39] ^ d4h;
        const b3l = t3l << 8 | t3h >>> 24, b3h = t3h << 8 | t3l >>> 24;
        const t4l = s[40] ^ d0l, t4h = s[41] ^ d0h;
        const b4l = t4l << 18 | t4h >>> 14, b4h = t4h << 18 | t4l >>> 14;
        T[20] = b0l ^ ~b1l & b2l;
        T[21] = b0h ^ ~b1h & b2h;
        T[22] = b1l ^ ~b2l & b3l;
        T[23] = b1h ^ ~b2h & b3h;
        T[24] = b2l ^ ~b3l & b4l;
        T[25] = b2h ^ ~b3h & b4h;
        T[26] = b3l ^ ~b4l & b0l;
        T[27] = b3h ^ ~b4h & b0h;
        T[28] = b4l ^ ~b0l & b1l;
        T[29] = b4h ^ ~b0h & b1h;
      }
      {
        const t0l = s[8] ^ d4l, t0h = s[9] ^ d4h;
        const b0l = t0l << 27 | t0h >>> 5, b0h = t0h << 27 | t0l >>> 5;
        const t1l = s[10] ^ d0l, t1h = s[11] ^ d0h;
        const b1l = t1h << 4 | t1l >>> 28, b1h = t1l << 4 | t1h >>> 28;
        const t2l = s[22] ^ d1l, t2h = s[23] ^ d1h;
        const b2l = t2l << 10 | t2h >>> 22, b2h = t2h << 10 | t2l >>> 22;
        const t3l = s[34] ^ d2l, t3h = s[35] ^ d2h;
        const b3l = t3l << 15 | t3h >>> 17, b3h = t3h << 15 | t3l >>> 17;
        const t4l = s[46] ^ d3l, t4h = s[47] ^ d3h;
        const b4l = t4h << 24 | t4l >>> 8, b4h = t4l << 24 | t4h >>> 8;
        T[30] = b0l ^ ~b1l & b2l;
        T[31] = b0h ^ ~b1h & b2h;
        T[32] = b1l ^ ~b2l & b3l;
        T[33] = b1h ^ ~b2h & b3h;
        T[34] = b2l ^ ~b3l & b4l;
        T[35] = b2h ^ ~b3h & b4h;
        T[36] = b3l ^ ~b4l & b0l;
        T[37] = b3h ^ ~b4h & b0h;
        T[38] = b4l ^ ~b0l & b1l;
        T[39] = b4h ^ ~b0h & b1h;
      }
      {
        const t0l = s[4] ^ d2l, t0h = s[5] ^ d2h;
        const b0l = t0h << 30 | t0l >>> 2, b0h = t0l << 30 | t0h >>> 2;
        const t1l = s[16] ^ d3l, t1h = s[17] ^ d3h;
        const b1l = t1h << 23 | t1l >>> 9, b1h = t1l << 23 | t1h >>> 9;
        const t2l = s[28] ^ d4l, t2h = s[29] ^ d4h;
        const b2l = t2h << 7 | t2l >>> 25, b2h = t2l << 7 | t2h >>> 25;
        const t3l = s[30] ^ d0l, t3h = s[31] ^ d0h;
        const b3l = t3h << 9 | t3l >>> 23, b3h = t3l << 9 | t3h >>> 23;
        const t4l = s[42] ^ d1l, t4h = s[43] ^ d1h;
        const b4l = t4l << 2 | t4h >>> 30, b4h = t4h << 2 | t4l >>> 30;
        T[40] = b0l ^ ~b1l & b2l;
        T[41] = b0h ^ ~b1h & b2h;
        T[42] = b1l ^ ~b2l & b3l;
        T[43] = b1h ^ ~b2h & b3h;
        T[44] = b2l ^ ~b3l & b4l;
        T[45] = b2h ^ ~b3h & b4h;
        T[46] = b3l ^ ~b4l & b0l;
        T[47] = b3h ^ ~b4h & b0h;
        T[48] = b4l ^ ~b0l & b1l;
        T[49] = b4h ^ ~b0h & b1h;
      }
    }
    {
      const c0l = T[0] ^ T[10] ^ T[20] ^ T[30] ^ T[40];
      const c0h = T[1] ^ T[11] ^ T[21] ^ T[31] ^ T[41];
      const c1l = T[2] ^ T[12] ^ T[22] ^ T[32] ^ T[42];
      const c1h = T[3] ^ T[13] ^ T[23] ^ T[33] ^ T[43];
      const c2l = T[4] ^ T[14] ^ T[24] ^ T[34] ^ T[44];
      const c2h = T[5] ^ T[15] ^ T[25] ^ T[35] ^ T[45];
      const c3l = T[6] ^ T[16] ^ T[26] ^ T[36] ^ T[46];
      const c3h = T[7] ^ T[17] ^ T[27] ^ T[37] ^ T[47];
      const c4l = T[8] ^ T[18] ^ T[28] ^ T[38] ^ T[48];
      const c4h = T[9] ^ T[19] ^ T[29] ^ T[39] ^ T[49];
      const d0l = c4l ^ (c1l << 1 | c1h >>> 31);
      const d0h = c4h ^ (c1h << 1 | c1l >>> 31);
      const d1l = c0l ^ (c2l << 1 | c2h >>> 31);
      const d1h = c0h ^ (c2h << 1 | c2l >>> 31);
      const d2l = c1l ^ (c3l << 1 | c3h >>> 31);
      const d2h = c1h ^ (c3h << 1 | c3l >>> 31);
      const d3l = c2l ^ (c4l << 1 | c4h >>> 31);
      const d3h = c2h ^ (c4h << 1 | c4l >>> 31);
      const d4l = c3l ^ (c0l << 1 | c0h >>> 31);
      const d4h = c3h ^ (c0h << 1 | c0l >>> 31);
      {
        const t0l = T[0] ^ d0l, t0h = T[1] ^ d0h;
        const b0l = t0l, b0h = t0h;
        const t1l = T[12] ^ d1l, t1h = T[13] ^ d1h;
        const b1l = t1h << 12 | t1l >>> 20, b1h = t1l << 12 | t1h >>> 20;
        const t2l = T[24] ^ d2l, t2h = T[25] ^ d2h;
        const b2l = t2h << 11 | t2l >>> 21, b2h = t2l << 11 | t2h >>> 21;
        const t3l = T[36] ^ d3l, t3h = T[37] ^ d3h;
        const b3l = t3l << 21 | t3h >>> 11, b3h = t3h << 21 | t3l >>> 11;
        const t4l = T[48] ^ d4l, t4h = T[49] ^ d4h;
        const b4l = t4l << 14 | t4h >>> 18, b4h = t4h << 14 | t4l >>> 18;
        s[0] = b0l ^ ~b1l & b2l ^ SHA3_IOTA_LO[round + 1];
        s[1] = b0h ^ ~b1h & b2h ^ SHA3_IOTA_HI[round + 1];
        s[2] = b1l ^ ~b2l & b3l;
        s[3] = b1h ^ ~b2h & b3h;
        s[4] = b2l ^ ~b3l & b4l;
        s[5] = b2h ^ ~b3h & b4h;
        s[6] = b3l ^ ~b4l & b0l;
        s[7] = b3h ^ ~b4h & b0h;
        s[8] = b4l ^ ~b0l & b1l;
        s[9] = b4h ^ ~b0h & b1h;
      }
      {
        const t0l = T[6] ^ d3l, t0h = T[7] ^ d3h;
        const b0l = t0l << 28 | t0h >>> 4, b0h = t0h << 28 | t0l >>> 4;
        const t1l = T[18] ^ d4l, t1h = T[19] ^ d4h;
        const b1l = t1l << 20 | t1h >>> 12, b1h = t1h << 20 | t1l >>> 12;
        const t2l = T[20] ^ d0l, t2h = T[21] ^ d0h;
        const b2l = t2l << 3 | t2h >>> 29, b2h = t2h << 3 | t2l >>> 29;
        const t3l = T[32] ^ d1l, t3h = T[33] ^ d1h;
        const b3l = t3h << 13 | t3l >>> 19, b3h = t3l << 13 | t3h >>> 19;
        const t4l = T[44] ^ d2l, t4h = T[45] ^ d2h;
        const b4l = t4h << 29 | t4l >>> 3, b4h = t4l << 29 | t4h >>> 3;
        s[10] = b0l ^ ~b1l & b2l;
        s[11] = b0h ^ ~b1h & b2h;
        s[12] = b1l ^ ~b2l & b3l;
        s[13] = b1h ^ ~b2h & b3h;
        s[14] = b2l ^ ~b3l & b4l;
        s[15] = b2h ^ ~b3h & b4h;
        s[16] = b3l ^ ~b4l & b0l;
        s[17] = b3h ^ ~b4h & b0h;
        s[18] = b4l ^ ~b0l & b1l;
        s[19] = b4h ^ ~b0h & b1h;
      }
      {
        const t0l = T[2] ^ d1l, t0h = T[3] ^ d1h;
        const b0l = t0l << 1 | t0h >>> 31, b0h = t0h << 1 | t0l >>> 31;
        const t1l = T[14] ^ d2l, t1h = T[15] ^ d2h;
        const b1l = t1l << 6 | t1h >>> 26, b1h = t1h << 6 | t1l >>> 26;
        const t2l = T[26] ^ d3l, t2h = T[27] ^ d3h;
        const b2l = t2l << 25 | t2h >>> 7, b2h = t2h << 25 | t2l >>> 7;
        const t3l = T[38] ^ d4l, t3h = T[39] ^ d4h;
        const b3l = t3l << 8 | t3h >>> 24, b3h = t3h << 8 | t3l >>> 24;
        const t4l = T[40] ^ d0l, t4h = T[41] ^ d0h;
        const b4l = t4l << 18 | t4h >>> 14, b4h = t4h << 18 | t4l >>> 14;
        s[20] = b0l ^ ~b1l & b2l;
        s[21] = b0h ^ ~b1h & b2h;
        s[22] = b1l ^ ~b2l & b3l;
        s[23] = b1h ^ ~b2h & b3h;
        s[24] = b2l ^ ~b3l & b4l;
        s[25] = b2h ^ ~b3h & b4h;
        s[26] = b3l ^ ~b4l & b0l;
        s[27] = b3h ^ ~b4h & b0h;
        s[28] = b4l ^ ~b0l & b1l;
        s[29] = b4h ^ ~b0h & b1h;
      }
      {
        const t0l = T[8] ^ d4l, t0h = T[9] ^ d4h;
        const b0l = t0l << 27 | t0h >>> 5, b0h = t0h << 27 | t0l >>> 5;
        const t1l = T[10] ^ d0l, t1h = T[11] ^ d0h;
        const b1l = t1h << 4 | t1l >>> 28, b1h = t1l << 4 | t1h >>> 28;
        const t2l = T[22] ^ d1l, t2h = T[23] ^ d1h;
        const b2l = t2l << 10 | t2h >>> 22, b2h = t2h << 10 | t2l >>> 22;
        const t3l = T[34] ^ d2l, t3h = T[35] ^ d2h;
        const b3l = t3l << 15 | t3h >>> 17, b3h = t3h << 15 | t3l >>> 17;
        const t4l = T[46] ^ d3l, t4h = T[47] ^ d3h;
        const b4l = t4h << 24 | t4l >>> 8, b4h = t4l << 24 | t4h >>> 8;
        s[30] = b0l ^ ~b1l & b2l;
        s[31] = b0h ^ ~b1h & b2h;
        s[32] = b1l ^ ~b2l & b3l;
        s[33] = b1h ^ ~b2h & b3h;
        s[34] = b2l ^ ~b3l & b4l;
        s[35] = b2h ^ ~b3h & b4h;
        s[36] = b3l ^ ~b4l & b0l;
        s[37] = b3h ^ ~b4h & b0h;
        s[38] = b4l ^ ~b0l & b1l;
        s[39] = b4h ^ ~b0h & b1h;
      }
      {
        const t0l = T[4] ^ d2l, t0h = T[5] ^ d2h;
        const b0l = t0h << 30 | t0l >>> 2, b0h = t0l << 30 | t0h >>> 2;
        const t1l = T[16] ^ d3l, t1h = T[17] ^ d3h;
        const b1l = t1h << 23 | t1l >>> 9, b1h = t1l << 23 | t1h >>> 9;
        const t2l = T[28] ^ d4l, t2h = T[29] ^ d4h;
        const b2l = t2h << 7 | t2l >>> 25, b2h = t2l << 7 | t2h >>> 25;
        const t3l = T[30] ^ d0l, t3h = T[31] ^ d0h;
        const b3l = t3h << 9 | t3l >>> 23, b3h = t3l << 9 | t3h >>> 23;
        const t4l = T[42] ^ d1l, t4h = T[43] ^ d1h;
        const b4l = t4l << 2 | t4h >>> 30, b4h = t4h << 2 | t4l >>> 30;
        s[40] = b0l ^ ~b1l & b2l;
        s[41] = b0h ^ ~b1h & b2h;
        s[42] = b1l ^ ~b2l & b3l;
        s[43] = b1h ^ ~b2h & b3h;
        s[44] = b2l ^ ~b3l & b4l;
        s[45] = b2h ^ ~b3h & b4h;
        s[46] = b3l ^ ~b4l & b0l;
        s[47] = b3h ^ ~b4h & b0h;
        s[48] = b4l ^ ~b0l & b1l;
        s[49] = b4h ^ ~b0h & b1h;
      }
    }
  }
  T.fill(0);
}
var isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
function swap32IfBE(arr) {
  if (isLE)
    return;
  for (let i = 0; i < arr.length; i++) {
    const word = arr[i];
    arr[i] = word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
  }
}
var KeccakCore = class {
  // NOTE: we accept arguments in bytes instead of bits here.
  constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
    Object.defineProperty(this, "state", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "pos", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: 0
    });
    Object.defineProperty(this, "posOut", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: 0
    });
    Object.defineProperty(this, "finished", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: false
    });
    Object.defineProperty(this, "state32", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "blockLen", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "suffix", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "outputLen", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "enableXOF", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "rounds", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    this.blockLen = blockLen;
    this.suffix = suffix;
    this.outputLen = outputLen;
    this.enableXOF = enableXOF;
    this.rounds = rounds;
    this.state = new Uint8Array(200);
    this.state32 = new Uint32Array(this.state.buffer);
  }
  /** Resets instance to initial (empty) state for reuse. */
  reset() {
    this.state.fill(0);
    this.pos = 0;
    this.posOut = 0;
    this.finished = false;
  }
  keccak() {
    swap32IfBE(this.state32);
    keccakP(this.state32, this.rounds);
    swap32IfBE(this.state32);
    this.posOut = 0;
    this.pos = 0;
  }
  /** Absorbs data. Caller must ensure valid state and input. */
  updateUnsafe(data) {
    const { blockLen, state } = this;
    const len = typedArrayLength.call(data);
    for (let pos = 0; pos < len; ) {
      const take = Math.min(blockLen - this.pos, len - pos);
      for (let i = 0; i < take; i++)
        state[this.pos++] ^= data[pos++];
      if (this.pos === blockLen)
        this.keccak();
    }
    return this;
  }
  finish() {
    if (this.finished)
      return;
    this.finished = true;
    const { state, suffix, pos, blockLen } = this;
    state[pos] ^= suffix;
    if ((suffix & 128) !== 0 && pos === blockLen - 1)
      this.keccak();
    state[blockLen - 1] ^= 128;
    this.keccak();
  }
  /** Squeezes into `out`. Caller must ensure valid state and output. */
  writeIntoUnsafe(out) {
    this.finish();
    const bufferOut = this.state;
    const { blockLen } = this;
    for (let pos = 0, len = out.length; pos < len; ) {
      if (this.posOut >= blockLen)
        this.keccak();
      const take = Math.min(blockLen - this.posOut, len - pos);
      out.set(bufferOut.subarray(this.posOut, this.posOut + take), pos);
      this.posOut += take;
      pos += take;
    }
    return out;
  }
};

// node_modules/mlkem/esm/src/consts.js
var N = 256;
var Q = 3329;
var Q_INV = 62209;
var NTT_ZETAS = [
  2285,
  2571,
  2970,
  1812,
  1493,
  1422,
  287,
  202,
  3158,
  622,
  1577,
  182,
  962,
  2127,
  1855,
  1468,
  573,
  2004,
  264,
  383,
  2500,
  1458,
  1727,
  3199,
  2648,
  1017,
  732,
  608,
  1787,
  411,
  3124,
  1758,
  1223,
  652,
  2777,
  1015,
  2036,
  1491,
  3047,
  1785,
  516,
  3321,
  3009,
  2663,
  1711,
  2167,
  126,
  1469,
  2476,
  3239,
  3058,
  830,
  107,
  1908,
  3082,
  2378,
  2931,
  961,
  1821,
  2604,
  448,
  2264,
  677,
  2054,
  2226,
  430,
  555,
  843,
  2078,
  871,
  1550,
  105,
  422,
  587,
  177,
  3094,
  3038,
  2869,
  1574,
  1653,
  3083,
  778,
  1159,
  3182,
  2552,
  1483,
  2727,
  1119,
  1739,
  644,
  2457,
  349,
  418,
  329,
  3173,
  3254,
  817,
  1097,
  603,
  610,
  1322,
  2044,
  1864,
  384,
  2114,
  3193,
  1218,
  1994,
  2455,
  220,
  2142,
  1670,
  2144,
  1799,
  2051,
  794,
  1819,
  2475,
  2459,
  478,
  3221,
  3021,
  996,
  991,
  958,
  1869,
  1522,
  1628
];
var NTT_ZETAS_INV = [
  1701,
  1807,
  1460,
  2371,
  2338,
  2333,
  308,
  108,
  2851,
  870,
  854,
  1510,
  2535,
  1278,
  1530,
  1185,
  1659,
  1187,
  3109,
  874,
  1335,
  2111,
  136,
  1215,
  2945,
  1465,
  1285,
  2007,
  2719,
  2726,
  2232,
  2512,
  75,
  156,
  3e3,
  2911,
  2980,
  872,
  2685,
  1590,
  2210,
  602,
  1846,
  777,
  147,
  2170,
  2551,
  246,
  1676,
  1755,
  460,
  291,
  235,
  3152,
  2742,
  2907,
  3224,
  1779,
  2458,
  1251,
  2486,
  2774,
  2899,
  1103,
  1275,
  2652,
  1065,
  2881,
  725,
  1508,
  2368,
  398,
  951,
  247,
  1421,
  3222,
  2499,
  271,
  90,
  853,
  1860,
  3203,
  1162,
  1618,
  666,
  320,
  8,
  2813,
  1544,
  282,
  1838,
  1293,
  2314,
  552,
  2677,
  2106,
  1571,
  205,
  2918,
  1542,
  2721,
  2597,
  2312,
  681,
  130,
  1602,
  1871,
  829,
  2946,
  3065,
  1325,
  2756,
  1861,
  1474,
  1202,
  2367,
  3147,
  1752,
  2707,
  171,
  3127,
  3042,
  1907,
  1836,
  1517,
  359,
  758,
  1441
];

// node_modules/mlkem/esm/src/utils.js
function byte(n) {
  return n & 255;
}
function int16(n) {
  return n << 16 >> 16;
}
function uint16(n) {
  return n & 65535;
}
function constantTimeCompare(x, y) {
  if (x.length != y.length) {
    return 0;
  }
  let v = 0;
  for (let i = 0; i < x.length; i++) {
    v |= x[i] ^ y[i];
  }
  let z = ~v & 255;
  z &= z >> 4;
  z &= z >> 2;
  z &= z >> 1;
  return z & 1;
}
function byteopsLoad32(x, o = 0) {
  return (x[o] | x[o + 1] << 8 | x[o + 2] << 16 | x[o + 3] << 24) >>> 0;
}
var typedArrayName = /* @__PURE__ */ (() => Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), Symbol.toStringTag).get)();
var typedArrayByteLength = /* @__PURE__ */ (() => Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), "byteLength").get)();
function byteLengthOf(value) {
  return typedArrayByteLength.call(value);
}
function assertBytes(value, name) {
  if (typedArrayName.call(value) !== "Uint8Array") {
    throw new Error(`${name} must be a Uint8Array`);
  }
}
function copyBytes(value) {
  return new Uint8Array(value);
}
function ownOption(opts, name) {
  return opts == null || Object.getOwnPropertyDescriptor(opts, name) === void 0 ? void 0 : opts[name];
}
function getCrypto() {
  if (globalThis.crypto === void 0) {
    throw new Error("Web Crypto API is not available");
  }
  return globalThis.crypto;
}

// node_modules/mlkem/esm/src/poly.js
function newPolyVec(n) {
  const v = new Array(n);
  for (let i = 0; i < n; i++) {
    v[i] = new Int16Array(N);
  }
  return v;
}
function zeroPolyVec(v) {
  for (let i = 0; i < v.length; i++) {
    v[i].fill(0);
  }
}
function polyToBytes(out, outOffset, a) {
  let t0, t1;
  for (let i = 0; i < N / 2; i++) {
    t0 = a[2 * i] - Q;
    t0 += t0 >> 31 & Q;
    t1 = a[2 * i + 1] - Q;
    t1 += t1 >> 31 & Q;
    out[outOffset + 3 * i + 0] = byte(t0);
    out[outOffset + 3 * i + 1] = byte(t0 >> 8) | byte(t1 << 4);
    out[outOffset + 3 * i + 2] = byte(t1 >> 4);
  }
}
function polyFromBytes(out, a, aOffset) {
  for (let i = 0; i < N / 2; i++) {
    out[2 * i] = int16((uint16(a[aOffset + 3 * i + 0]) >> 0 | uint16(a[aOffset + 3 * i + 1]) << 8) & 4095);
    out[2 * i + 1] = int16((uint16(a[aOffset + 3 * i + 1]) >> 4 | uint16(a[aOffset + 3 * i + 2]) << 4) & 4095);
  }
}
function rejUniform(out, outOffset, buf, bufl, len) {
  let ctr = 0;
  let val0, val1;
  for (let pos = 0; ctr < len && pos + 3 <= bufl; ) {
    val0 = (uint16(buf[pos] >> 0) | uint16(buf[pos + 1]) << 8) & 4095;
    val1 = (uint16(buf[pos + 1] >> 4) | uint16(buf[pos + 2]) << 4) & 4095;
    pos = pos + 3;
    if (val0 < Q) {
      out[outOffset + ctr] = val0;
      ctr = ctr + 1;
    }
    if (ctr < len && val1 < Q) {
      out[outOffset + ctr] = val1;
      ctr = ctr + 1;
    }
  }
  return ctr;
}
function cbd2(out, buf) {
  let t, d;
  let a, b;
  for (let i = 0; i < N / 8; i++) {
    t = byteopsLoad32(buf, 4 * i);
    d = t & 1431655765;
    d = d + (t >> 1 & 1431655765);
    for (let j = 0; j < 8; j++) {
      a = int16(d >> 4 * j + 0 & 3);
      b = int16(d >> 4 * j + 2 & 3);
      out[8 * i + j] = a - b;
    }
  }
}
function ntt(r) {
  for (let j = 0, k = 1, l = 128; l >= 2; l >>= 1) {
    for (let start = 0; start < 256; start = j + l) {
      const zeta = NTT_ZETAS[k];
      k = k + 1;
      for (j = start; j < start + l; j++) {
        const t = nttFqMul(zeta, r[j + l]);
        r[j + l] = r[j] - t;
        r[j] = r[j] + t;
      }
    }
  }
  return r;
}
function nttFqMul(a, b) {
  const ab = a * b;
  const u = Math.imul(ab, Q_INV) << 16 >> 16;
  return ab - u * Q >> 16;
}
function reduce(r) {
  for (let i = 0; i < N; i++) {
    r[i] = barrett(r[i]);
  }
  return r;
}
var BARRETT_V = 20159;
function barrett(a) {
  return a - Math.imul(Math.imul(a, BARRETT_V) >> 26, Q);
}
function polyToMont(r) {
  const f = 1353;
  for (let i = 0; i < N; i++) {
    const a = r[i] * f;
    const u = Math.imul(a, Q_INV) << 16 >> 16;
    r[i] = a - u * Q >> 16;
  }
  return r;
}
function multiply(r, a, b) {
  r.fill(0);
  for (let i = 0; i < a.length; i++) {
    baseMulAdd(r, a[i], b[i]);
  }
  return reduce(r);
}
function baseMulAdd(r, a, b) {
  for (let i = 0; i < N / 4; i++) {
    const idx = 4 * i;
    const a0 = a[idx], a1 = a[idx + 1], a2 = a[idx + 2], a3 = a[idx + 3];
    const b0 = b[idx], b1 = b[idx + 1], b2 = b[idx + 2], b3 = b[idx + 3];
    const zeta = NTT_ZETAS[64 + i];
    r[idx] += nttFqMul(nttFqMul(a1, b1), zeta) + nttFqMul(a0, b0);
    r[idx + 1] += nttFqMul(a0, b1) + nttFqMul(a1, b0);
    r[idx + 2] += nttFqMul(nttFqMul(a3, b3), -zeta) + nttFqMul(a2, b2);
    r[idx + 3] += nttFqMul(a2, b3) + nttFqMul(a3, b2);
  }
}
function add(a, b) {
  for (let i = 0; i < N; i++) {
    a[i] += b[i];
  }
  return a;
}
function subtract(a, b) {
  for (let i = 0; i < N; i++) {
    a[i] -= b[i];
  }
  return a;
}
function nttInverse(r) {
  let j = 0;
  for (let k = 0, l = 2; l <= 128; l <<= 1) {
    for (let start = 0; start < 256; start = j + l) {
      const zeta = NTT_ZETAS_INV[k];
      k = k + 1;
      for (j = start; j < start + l; j++) {
        const t = r[j];
        r[j] = barrett(t + r[j + l]);
        r[j + l] = t - r[j + l];
        r[j + l] = nttFqMul(zeta, r[j + l]);
      }
    }
  }
  for (j = 0; j < 256; j++) {
    r[j] = nttFqMul(r[j], NTT_ZETAS_INV[127]);
  }
  return r;
}
function addMsg(r, msg) {
  let mask;
  for (let i = 0; i < N / 8; i++) {
    for (let j = 0; j < 8; j++) {
      mask = -1 * int16(msg[i] >> j & 1);
      r[8 * i + j] += mask & int16((Q + 1) / 2);
    }
  }
}
function polyToMsg(msg, a) {
  let t, v;
  for (let i = 0; i < N / 8; i++) {
    let m = 0;
    for (let j = 0; j < 8; j++) {
      v = a[8 * i + j] - Q;
      v += v >> 31 & Q;
      t = Math.imul((v << 1) + 1665, 80635) >>> 28 & 1;
      m |= t << j;
    }
    msg[i] = m;
  }
}
var COMPRESS_M = 645084;
var COMPRESS_C10 = 1048261;
var COMPRESS_C4 = 67108864;
var COMPRESS_M11 = 1290168;
var COMPRESS_C11 = 1047588;
var COMPRESS_C5 = 33554432;
function compressU10(r, u) {
  const t = new Array(4);
  for (let rr = 0, i = 0; i < u.length; i++) {
    for (let j = 0; j < N / 4; j++) {
      for (let k = 0; k < 4; k++) {
        t[k] = Math.imul(u[i][4 * j + k], COMPRESS_M) + COMPRESS_C10 >>> 21 & 1023;
      }
      r[rr++] = byte(t[0] >> 0);
      r[rr++] = byte(t[0] >> 8 | t[1] << 2);
      r[rr++] = byte(t[1] >> 6 | t[2] << 4);
      r[rr++] = byte(t[2] >> 4 | t[3] << 6);
      r[rr++] = byte(t[3] >> 2);
    }
  }
}
function compressV4(r, v) {
  const t = new Array(8);
  for (let rr = 0, i = 0; i < N / 8; i++) {
    for (let j = 0; j < 8; j++) {
      t[j] = Math.imul(v[8 * i + j], COMPRESS_M) + COMPRESS_C4 >>> 27 & 15;
    }
    r[rr++] = t[0] | t[1] << 4;
    r[rr++] = t[2] | t[3] << 4;
    r[rr++] = t[4] | t[5] << 4;
    r[rr++] = t[6] | t[7] << 4;
  }
}
function decompressU10(u, a) {
  const t = new Array(4);
  for (let aa = 0, i = 0; i < u.length; i++) {
    for (let j = 0; j < N / 4; j++) {
      t[0] = uint16(a[aa + 0]) >> 0 | uint16(a[aa + 1]) << 8;
      t[1] = uint16(a[aa + 1]) >> 2 | uint16(a[aa + 2]) << 6;
      t[2] = uint16(a[aa + 2]) >> 4 | uint16(a[aa + 3]) << 4;
      t[3] = uint16(a[aa + 3]) >> 6 | uint16(a[aa + 4]) << 2;
      aa = aa + 5;
      for (let k = 0; k < 4; k++) {
        u[i][4 * j + k] = int16((t[k] & 1023) * Q + 512 >> 10);
      }
    }
  }
}
function decompressV4(v, a) {
  for (let aa = 0, i = 0; i < N / 2; i++, aa++) {
    v[2 * i + 0] = int16((a[aa] & 15) * Q + 8 >> 4);
    v[2 * i + 1] = int16((a[aa] >> 4) * Q + 8 >> 4);
  }
}
function compressU11(r, u) {
  const t = new Array(8);
  for (let rr = 0, i = 0; i < u.length; i++) {
    for (let j = 0; j < N / 8; j++) {
      for (let k = 0; k < 8; k++) {
        t[k] = Math.imul(u[i][8 * j + k], COMPRESS_M11) + COMPRESS_C11 >>> 21 & 2047;
      }
      r[rr++] = byte(t[0] >> 0);
      r[rr++] = byte(t[0] >> 8 | t[1] << 3);
      r[rr++] = byte(t[1] >> 5 | t[2] << 6);
      r[rr++] = byte(t[2] >> 2);
      r[rr++] = byte(t[2] >> 10 | t[3] << 1);
      r[rr++] = byte(t[3] >> 7 | t[4] << 4);
      r[rr++] = byte(t[4] >> 4 | t[5] << 7);
      r[rr++] = byte(t[5] >> 1);
      r[rr++] = byte(t[5] >> 9 | t[6] << 2);
      r[rr++] = byte(t[6] >> 6 | t[7] << 5);
      r[rr++] = byte(t[7] >> 3);
    }
  }
}
function compressV5(r, v) {
  const t = new Array(8);
  for (let rr = 0, i = 0; i < N / 8; i++) {
    for (let j = 0; j < 8; j++) {
      t[j] = Math.imul(v[8 * i + j], COMPRESS_M) + COMPRESS_C5 >>> 26 & 31;
    }
    r[rr++] = byte(t[0] >> 0 | t[1] << 5);
    r[rr++] = byte(t[1] >> 3 | t[2] << 2 | t[3] << 7);
    r[rr++] = byte(t[3] >> 1 | t[4] << 4);
    r[rr++] = byte(t[4] >> 4 | t[5] << 1 | t[6] << 6);
    r[rr++] = byte(t[6] >> 2 | t[7] << 3);
  }
}
function decompressU11(u, a) {
  const t = new Array(8);
  for (let aa = 0, i = 0; i < u.length; i++) {
    for (let j = 0; j < N / 8; j++) {
      t[0] = uint16(a[aa + 0]) >> 0 | uint16(a[aa + 1]) << 8;
      t[1] = uint16(a[aa + 1]) >> 3 | uint16(a[aa + 2]) << 5;
      t[2] = uint16(a[aa + 2]) >> 6 | uint16(a[aa + 3]) << 2 | uint16(a[aa + 4]) << 10;
      t[3] = uint16(a[aa + 4]) >> 1 | uint16(a[aa + 5]) << 7;
      t[4] = uint16(a[aa + 5]) >> 4 | uint16(a[aa + 6]) << 4;
      t[5] = uint16(a[aa + 6]) >> 7 | uint16(a[aa + 7]) << 1 | uint16(a[aa + 8]) << 9;
      t[6] = uint16(a[aa + 8]) >> 2 | uint16(a[aa + 9]) << 6;
      t[7] = uint16(a[aa + 9]) >> 5 | uint16(a[aa + 10]) << 3;
      aa = aa + 11;
      for (let k = 0; k < 8; k++) {
        u[i][8 * j + k] = (t[k] & 2047) * Q + 1024 >> 11;
      }
    }
  }
}
function decompressV5(v, a) {
  const t = new Array(8);
  for (let aa = 0, i = 0; i < N / 8; i++) {
    t[0] = a[aa + 0] >> 0;
    t[1] = a[aa + 0] >> 5 | a[aa + 1] << 3;
    t[2] = a[aa + 1] >> 2;
    t[3] = a[aa + 1] >> 7 | a[aa + 2] << 1;
    t[4] = a[aa + 2] >> 4 | a[aa + 3] << 4;
    t[5] = a[aa + 3] >> 1;
    t[6] = a[aa + 3] >> 6 | a[aa + 4] << 2;
    t[7] = a[aa + 4] >> 3;
    aa = aa + 5;
    for (let j = 0; j < 8; j++) {
      v[8 * i + j] = int16((t[j] & 31) * Q + 16 >> 5);
    }
  }
}

// node_modules/mlkem/esm/src/params.js
var SEED_SIZE = 64;
var MSG_SIZE = 32;
function pkSizeOf(p) {
  return 384 * p.k + 32;
}
function skSizeOf(p) {
  return 768 * p.k + 96;
}
function ctSizeOf(p) {
  return 32 * (p.du * p.k + p.dv);
}
var ML_KEM_768_KEYGEN = {
  name: "ML-KEM-768",
  k: 3,
  eta1: 2,
  du: 10,
  dv: 4,
  cbd1: cbd2
};
var ML_KEM_768_ENCAP = {
  name: "ML-KEM-768",
  k: 3,
  eta1: 2,
  du: 10,
  dv: 4,
  cbd1: cbd2,
  compressU: compressU10,
  compressV: compressV4
};
var ML_KEM_768_DECAP = {
  name: "ML-KEM-768",
  k: 3,
  eta1: 2,
  du: 10,
  dv: 4,
  cbd1: cbd2,
  compressU: compressU10,
  compressV: compressV4,
  decompressU: decompressU10,
  decompressV: decompressV4
};
var ML_KEM_1024_KEYGEN = {
  name: "ML-KEM-1024",
  k: 4,
  eta1: 2,
  du: 11,
  dv: 5,
  cbd1: cbd2
};
var ML_KEM_1024_ENCAP = {
  name: "ML-KEM-1024",
  k: 4,
  eta1: 2,
  du: 11,
  dv: 5,
  cbd1: cbd2,
  compressU: compressU11,
  compressV: compressV5
};
var ML_KEM_1024_DECAP = {
  name: "ML-KEM-1024",
  k: 4,
  eta1: 2,
  du: 11,
  dv: 5,
  cbd1: cbd2,
  compressU: compressU11,
  compressV: compressV5,
  decompressU: decompressU11,
  decompressV: decompressV5
};

// node_modules/mlkem/esm/src/mlKemBase.js
function newEncapKey(k) {
  const aT = new Array(k);
  for (let i = 0; i < k; i++) {
    aT[i] = newPolyVec(k);
  }
  return { tHat: newPolyVec(k), aT, h: new Uint8Array(32) };
}
function newDecapKey(k) {
  return { ...newEncapKey(k), sHat: newPolyVec(k), z: new Uint8Array(32) };
}
function zeroKey(key) {
  zeroPolyVec(key.tHat);
  for (let i = 0; i < key.aT.length; i++) {
    zeroPolyVec(key.aT[i]);
  }
  key.h.fill(0);
  if (key.sHat !== void 0)
    zeroPolyVec(key.sHat);
  key.z?.fill(0);
}
var MlKemBase = class {
  constructor(params) {
    Object.defineProperty(this, "_sha3_512", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new KeccakCore(72, 6, 64)
    });
    Object.defineProperty(this, "_sha3_256", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new KeccakCore(136, 6, 32)
    });
    Object.defineProperty(this, "_shake128", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new KeccakCore(168, 31, 672, true)
    });
    Object.defineProperty(this, "_shake256", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new KeccakCore(136, 31, 32, true)
    });
    Object.defineProperty(this, "_bufG", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new Uint8Array(64)
    });
    Object.defineProperty(this, "_bufJ", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new Uint8Array(32)
    });
    Object.defineProperty(this, "_bufXof", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new Uint8Array(672)
    });
    Object.defineProperty(this, "_bufXofBlock", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new Uint8Array(168)
    });
    Object.defineProperty(this, "_bufPrf1", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_bufPrf2", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new Uint8Array(128)
    });
    Object.defineProperty(this, "_nonce", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new Uint8Array(1)
    });
    Object.defineProperty(this, "_xofSeed", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new Uint8Array(34)
    });
    Object.defineProperty(this, "_kByte", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_noise", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_u", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_v", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new Int16Array(N)
    });
    Object.defineProperty(this, "_w", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new Int16Array(N)
    });
    Object.defineProperty(this, "_msg", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new Uint8Array(32)
    });
    Object.defineProperty(this, "_ct", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_key", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    const k = params.k;
    this._bufPrf1 = new Uint8Array(64 * params.eta1);
    this._kByte = Uint8Array.of(k);
    this._noise = newPolyVec(2 * k + 1);
    this._u = newPolyVec(k);
    this._ct = new Uint8Array(ctSizeOf(params));
    this._key = newDecapKey(k);
  }
  /** Wipes what an operation has left in the instance. */
  _zero() {
    this._bufG.fill(0);
    this._bufJ.fill(0);
    this._bufXof.fill(0);
    this._bufXofBlock.fill(0);
    this._bufPrf1.fill(0);
    this._bufPrf2.fill(0);
    this._nonce[0] = 0;
    this._xofSeed.fill(0);
    zeroPolyVec(this._noise);
    zeroPolyVec(this._u);
    this._v.fill(0);
    this._w.fill(0);
    this._msg.fill(0);
    this._ct.fill(0);
    zeroKey(this._key);
    this._sha3_512.reset();
    this._sha3_256.reset();
    this._shake128.reset();
    this._shake256.reset();
  }
  /** G: SHA3-512 of `a || b`, in two halves. */
  _g(a, b) {
    this._sha3_512.reset();
    this._sha3_512.updateUnsafe(a).updateUnsafe(b).writeIntoUnsafe(this._bufG);
    return [this._bufG.subarray(0, 32), this._bufG.subarray(32, 64)];
  }
  /** H: SHA3-256 of `msg`, into `out`. */
  _h(out, msg) {
    this._sha3_256.reset();
    this._sha3_256.updateUnsafe(msg).writeIntoUnsafe(out);
  }
  /** J: SHAKE256 of `z || c`, of 32 octets. */
  _j(z, c) {
    this._shake256.reset();
    this._shake256.updateUnsafe(z).updateUnsafe(c).writeIntoUnsafe(this._bufJ);
    return this._bufJ;
  }
  /** PRF: SHAKE256 of `sigma || nonce`, filling `out`. */
  _prf(out, sigma, nonce) {
    this._nonce[0] = nonce;
    this._shake256.reset();
    this._shake256.updateUnsafe(sigma).updateUnsafe(this._nonce).writeIntoUnsafe(out);
    return out;
  }
  /**
   * Samples the matrix A, or A transposed, from rho into `a`: SampleNTT
   * (FIPS 203, Algorithm 7) for each of its polynomials.
   */
  _sampleMatrix(a, rho, transposed) {
    const k = a.length;
    this._xofSeed.set(rho);
    for (let ctr = 0, i = 0; i < k; i++) {
      for (let j = 0; j < k; j++) {
        if (transposed) {
          this._xofSeed[rho.length] = i;
          this._xofSeed[rho.length + 1] = j;
        } else {
          this._xofSeed[rho.length] = j;
          this._xofSeed[rho.length + 1] = i;
        }
        this._shake128.reset();
        const output = this._shake128.updateUnsafe(this._xofSeed).writeIntoUnsafe(this._bufXof);
        ctr = rejUniform(a[i][j], 0, output.subarray(0, 504), 504, N);
        if (ctr < N) {
          ctr += rejUniform(a[i][j], ctr, output.subarray(504, 672), 168, N - ctr);
          while (ctr < N) {
            this._shake128.writeIntoUnsafe(this._bufXofBlock);
            ctr += rejUniform(a[i][j], ctr, this._bufXofBlock, 168, N - ctr);
          }
        }
      }
    }
  }
};
var BASES = /* @__PURE__ */ new Map();
function baseOf(params) {
  let b = BASES.get(params.k);
  if (b === void 0) {
    BASES.set(params.k, b = new MlKemBase(params));
  }
  return b;
}

// node_modules/mlkem/esm/_dnt.shims.js
var dntGlobals = {};
var dntGlobalThis = createMergeProxy(globalThis, dntGlobals);
function createMergeProxy(baseObj, extObj) {
  return new Proxy(baseObj, {
    get(_target, prop, _receiver) {
      if (prop in extObj) {
        return extObj[prop];
      } else {
        return baseObj[prop];
      }
    },
    set(_target, prop, value) {
      if (prop in extObj) {
        delete extObj[prop];
      }
      baseObj[prop] = value;
      return true;
    },
    deleteProperty(_target, prop) {
      let success = false;
      if (prop in extObj) {
        delete extObj[prop];
        success = true;
      }
      if (prop in baseObj) {
        delete baseObj[prop];
        success = true;
      }
      return success;
    },
    ownKeys(_target) {
      const baseKeys = Reflect.ownKeys(baseObj);
      const extKeys = Reflect.ownKeys(extObj);
      const extKeysSet = new Set(extKeys);
      return [...baseKeys.filter((k) => !extKeysSet.has(k)), ...extKeys];
    },
    defineProperty(_target, prop, desc) {
      if (prop in extObj) {
        delete extObj[prop];
      }
      Reflect.defineProperty(baseObj, prop, desc);
      return true;
    },
    getOwnPropertyDescriptor(_target, prop) {
      if (prop in extObj) {
        return Reflect.getOwnPropertyDescriptor(extObj, prop);
      } else {
        return Reflect.getOwnPropertyDescriptor(baseObj, prop);
      }
    },
    has(_target, prop) {
      return prop in extObj || prop in baseObj;
    }
  });
}

// node_modules/mlkem/esm/src/native.js
function nativeByDefault(name, g = dntGlobalThis) {
  const node = g.process?.versions?.node;
  if (node === void 0 || g.Bun !== void 0 || g.Deno !== void 0 || g.process?.versions?.llrt !== void 0 || g.navigator?.userAgent === "Cloudflare-Workers" || g.Cloudflare !== void 0) {
    return true;
  }
  if (name === "ML-KEM-512")
    return false;
  const [major, minor] = node.split(".").map(Number);
  return major >= 27 || major === 26 && minor >= 12 || major === 24 && minor >= 23;
}
function nativeSubtle(option, name) {
  if (option === false)
    return void 0;
  if (option !== true && (option ?? "auto") !== "auto") {
    throw new Error('useWebCrypto must be a boolean or "auto"');
  }
  if (option !== true && !nativeByDefault(name))
    return void 0;
  const subtle = dntGlobalThis.crypto?.subtle;
  return typeof subtle?.encapsulateBits === "function" && typeof subtle.decapsulateBits === "function" ? subtle : void 0;
}
async function importNativeKey(subtle, format, key, name, usage) {
  if (subtle === void 0)
    return void 0;
  try {
    return {
      subtle,
      key: await subtle.importKey(
        // not in the type definitions of TypeScript yet
        format,
        key,
        { name },
        false,
        [usage]
      )
    };
  } catch {
    return void 0;
  }
}
var GENERATED_USAGES = ["decapsulateBits"];
function exportNativeKey(subtle, format, key) {
  return subtle.exportKey(format, key);
}
async function generateNativeKeyPair(subtle, name, pkSize) {
  if (subtle === void 0)
    return void 0;
  let seed;
  try {
    const pair = await subtle.generateKey({ name }, true, GENERATED_USAGES);
    const pk = new Uint8Array(await exportNativeKey(subtle, "raw-public", pair.publicKey));
    seed = new Uint8Array(await exportNativeKey(subtle, "raw-seed", pair.privateKey));
    if (pk.byteLength === pkSize && seed.byteLength === SEED_SIZE) {
      return [pk, seed];
    }
  } catch {
  }
  seed?.fill(0);
  return void 0;
}
async function generateNativeKey(subtle, name, pkSize) {
  if (subtle === void 0)
    return void 0;
  try {
    const pair = await subtle.generateKey({ name }, false, GENERATED_USAGES);
    const pk = new Uint8Array(await exportNativeKey(subtle, "raw-public", pair.publicKey));
    if (pk.byteLength === pkSize) {
      return [pk, { subtle, key: pair.privateKey }];
    }
  } catch {
  }
  return void 0;
}

// node_modules/mlkem/esm/src/mlKemEncapsulator.js
var __classPrivateFieldSet = function(receiver, state, value, kind, f) {
  if (kind === "m") throw new TypeError("Private method is not writable");
  if (kind === "a" && !f) throw new TypeError("Private accessor was defined without a setter");
  if (typeof state === "function" ? receiver !== state || !f : !state.has(receiver)) throw new TypeError("Cannot write private member to an object whose class did not declare it");
  return kind === "a" ? f.call(receiver, value) : f ? f.value = value : state.set(receiver, value), value;
};
var __classPrivateFieldGet = function(receiver, state, kind, f) {
  if (kind === "a" && !f) throw new TypeError("Private accessor was defined without a getter");
  if (typeof state === "function" ? receiver !== state || !f : !state.has(receiver)) throw new TypeError("Cannot read private member from an object whose class did not declare it");
  return kind === "m" ? f : kind === "a" ? f.call(receiver) : f ? f.value : state.get(receiver);
};
var _MlKemEncapsulator_instances;
var _MlKemEncapsulator_params;
var _MlKemEncapsulator_api;
var _MlKemEncapsulator_pk;
var _MlKemEncapsulator_key;
var _MlKemEncapsulator_native;
var _MlKemEncapsulator_decoded;
var _MlKemEncapsulator_nativeEncap;
function checkModulus(pk, k) {
  for (let i = 0; i < 384 * k; i += 3) {
    const d1 = pk[i] | (pk[i + 1] & 15) << 8;
    const d2 = pk[i + 1] >> 4 | pk[i + 2] << 4;
    if (d1 >= Q || d2 >= Q) {
      return false;
    }
  }
  return true;
}
function decodeEncapKey(b, key, pk) {
  const k = key.tHat.length;
  for (let i = 0; i < k; i++) {
    polyFromBytes(key.tHat[i], pk, i * 384);
  }
  b._sampleMatrix(key.aT, pk.subarray(384 * k), true);
  b._h(key.h, pk);
}
function kPkeEncrypt(p, b, key, m, r, ct) {
  const k = p.k;
  const y = b._noise;
  for (let i = 0; i < k; i++) {
    p.cbd1(y[i], b._prf(b._bufPrf1, r, i));
    reduce(ntt(y[i]));
  }
  for (let i = k; i <= 2 * k; i++) {
    cbd2(y[i], b._prf(b._bufPrf2, r, i));
  }
  const u = b._u;
  for (let i = 0; i < k; i++) {
    nttInverse(multiply(u[i], key.aT[i], y));
    reduce(add(u[i], y[k + i]));
  }
  const v = b._v;
  nttInverse(multiply(v, key.tHat, y));
  add(v, y[2 * k]);
  addMsg(v, m);
  reduce(v);
  const uSize = 32 * p.du * k;
  p.compressU(ct.subarray(0, uSize), u);
  p.compressV(ct.subarray(uSize), v);
}
function encapsInternal(p, b, key, m) {
  const [ss, r] = b._g(m, key.h);
  const ct = new Uint8Array(ctSizeOf(p));
  kPkeEncrypt(p, b, key, m, r, ct);
  return [ct, ss.slice()];
}
var MlKemEncapsulator = class _MlKemEncapsulator {
  constructor(params, api, pk) {
    _MlKemEncapsulator_instances.add(this);
    _MlKemEncapsulator_params.set(this, void 0);
    _MlKemEncapsulator_api.set(this, void 0);
    _MlKemEncapsulator_pk.set(this, void 0);
    _MlKemEncapsulator_key.set(this, void 0);
    _MlKemEncapsulator_native.set(this, void 0);
    __classPrivateFieldSet(this, _MlKemEncapsulator_params, params, "f");
    __classPrivateFieldSet(this, _MlKemEncapsulator_api, api, "f");
    __classPrivateFieldSet(this, _MlKemEncapsulator_pk, pk, "f");
  }
  /** Encapsulates: returns [ciphertext, sharedSecret]. */
  async encap(opts) {
    let m;
    try {
      const seed = ownOption(opts, "seed");
      if (seed === void 0) {
        const native = __classPrivateFieldGet(this, _MlKemEncapsulator_native, "f");
        if (native !== void 0) {
          const res = await __classPrivateFieldGet(this, _MlKemEncapsulator_instances, "m", _MlKemEncapsulator_nativeEncap).call(this, native);
          if (res !== void 0)
            return res;
        }
        m = new Uint8Array(MSG_SIZE);
        __classPrivateFieldGet(this, _MlKemEncapsulator_api, "f").getRandomValues(m);
      } else {
        assertBytes(seed, "seed");
        if (byteLengthOf(seed) !== MSG_SIZE) {
          throw new Error("seed must be 32 bytes in length");
        }
        m = copyBytes(seed);
        if (m.byteLength !== MSG_SIZE) {
          throw new Error("seed must be 32 bytes in length");
        }
      }
      const b = baseOf(__classPrivateFieldGet(this, _MlKemEncapsulator_params, "f"));
      try {
        return encapsInternal(__classPrivateFieldGet(this, _MlKemEncapsulator_params, "f"), b, __classPrivateFieldGet(this, _MlKemEncapsulator_instances, "m", _MlKemEncapsulator_decoded).call(this, b), m);
      } finally {
        b._zero();
      }
    } catch (e) {
      throw new MlKemError(e);
    } finally {
      m?.fill(0);
    }
  }
  /**
   * Creates an encapsulator which holds a public key.
   * @internal
   */
  static async _create(params, pk, opts) {
    try {
      assertBytes(pk, "pk");
      if (byteLengthOf(pk) !== pkSizeOf(params)) {
        throw new Error("invalid encapsulation key");
      }
      const subtle = nativeSubtle(ownOption(opts, "useWebCrypto"), params.name);
      const key = copyBytes(pk);
      if (key.byteLength !== pkSizeOf(params) || !checkModulus(key, params.k)) {
        throw new Error("invalid encapsulation key");
      }
      const encapsulator = new _MlKemEncapsulator(params, getCrypto(), key);
      __classPrivateFieldSet(encapsulator, _MlKemEncapsulator_native, await importNativeKey(subtle, "raw-public", key, params.name, "encapsulateBits"), "f");
      if (__classPrivateFieldGet(encapsulator, _MlKemEncapsulator_native, "f") === void 0) {
        const b = baseOf(params);
        try {
          __classPrivateFieldGet(encapsulator, _MlKemEncapsulator_instances, "m", _MlKemEncapsulator_decoded).call(encapsulator, b);
        } finally {
          b._zero();
        }
      }
      return encapsulator;
    } catch (e) {
      throw new MlKemError(e);
    }
  }
};
_MlKemEncapsulator_params = /* @__PURE__ */ new WeakMap(), _MlKemEncapsulator_api = /* @__PURE__ */ new WeakMap(), _MlKemEncapsulator_pk = /* @__PURE__ */ new WeakMap(), _MlKemEncapsulator_key = /* @__PURE__ */ new WeakMap(), _MlKemEncapsulator_native = /* @__PURE__ */ new WeakMap(), _MlKemEncapsulator_instances = /* @__PURE__ */ new WeakSet(), _MlKemEncapsulator_decoded = function _MlKemEncapsulator_decoded2(b) {
  let key = __classPrivateFieldGet(this, _MlKemEncapsulator_key, "f");
  if (key === void 0) {
    key = newEncapKey(__classPrivateFieldGet(this, _MlKemEncapsulator_params, "f").k);
    decodeEncapKey(b, key, __classPrivateFieldGet(this, _MlKemEncapsulator_pk, "f"));
    __classPrivateFieldSet(this, _MlKemEncapsulator_key, key, "f");
  }
  return key;
}, _MlKemEncapsulator_nativeEncap = /** Returns undefined on failure. */
async function _MlKemEncapsulator_nativeEncap2(native) {
  let ss;
  try {
    const res = await native.subtle.encapsulateBits({ name: __classPrivateFieldGet(this, _MlKemEncapsulator_params, "f").name }, native.key);
    ss = new Uint8Array(res.sharedKey);
    const ct = new Uint8Array(res.ciphertext);
    if (ct.byteLength === ctSizeOf(__classPrivateFieldGet(this, _MlKemEncapsulator_params, "f")) && ss.byteLength === 32) {
      return [ct, ss];
    }
  } catch {
  }
  ss?.fill(0);
  __classPrivateFieldSet(this, _MlKemEncapsulator_native, void 0, "f");
  return void 0;
};

// node_modules/mlkem/esm/src/mlKemKeyGen.js
function kPkeKeyGen(p, b, key, d) {
  const k = p.k;
  const [rho, sigma] = b._g(d, b._kByte);
  const a = key.aT.map((_, i) => key.aT.map((row) => row[i]));
  b._sampleMatrix(a, rho, false);
  const sHat = key.sHat;
  const tHat = key.tHat;
  const e = b._noise;
  for (let i = 0; i < k; i++) {
    p.cbd1(sHat[i], b._prf(b._bufPrf1, sigma, i));
    p.cbd1(e[i], b._prf(b._bufPrf1, sigma, k + i));
    reduce(ntt(sHat[i]));
    ntt(e[i]);
  }
  const pk = new Uint8Array(pkSizeOf(p));
  for (let i = 0; i < k; i++) {
    polyToMont(multiply(tHat[i], a[i], sHat));
    reduce(add(tHat[i], e[i]));
    polyToBytes(pk, i * 384, tHat[i]);
  }
  pk.set(rho, 384 * k);
  return pk;
}
function deriveKey(p, b, key, seed) {
  const pk = kPkeKeyGen(p, b, key, seed.subarray(0, 32));
  b._h(key.h, pk);
  key.z.set(seed.subarray(32, 64));
  return pk;
}
function deriveKeyPairInternal(p, seed) {
  const b = baseOf(p);
  try {
    const k = p.k;
    const key = b._key;
    const pk = deriveKey(p, b, key, seed);
    const dk = new Uint8Array(skSizeOf(p));
    for (let i = 0; i < k; i++) {
      polyToBytes(dk, i * 384, key.sHat[i]);
    }
    dk.set(pk, 384 * k);
    dk.set(key.h, 768 * k + 32);
    dk.set(key.z, 768 * k + 64);
    return [pk, dk];
  } finally {
    b._zero();
  }
}
function publicKeyOf(p, seed) {
  const b = baseOf(p);
  try {
    return kPkeKeyGen(p, b, b._key, seed.subarray(0, 32));
  } finally {
    b._zero();
  }
}
async function generateKeyPair(params, opts) {
  let seed;
  try {
    const native = await generateNativeKeyPair(nativeSubtle(ownOption(opts, "useWebCrypto"), params.name), params.name, pkSizeOf(params));
    if (native !== void 0)
      return native;
    seed = new Uint8Array(SEED_SIZE);
    getCrypto().getRandomValues(seed);
    return [publicKeyOf(params, seed), seed];
  } catch (e) {
    seed?.fill(0);
    throw new MlKemError(e);
  }
}

// node_modules/mlkem/esm/src/mlKemDecapsulator.js
var __classPrivateFieldSet2 = function(receiver, state, value, kind, f) {
  if (kind === "m") throw new TypeError("Private method is not writable");
  if (kind === "a" && !f) throw new TypeError("Private accessor was defined without a setter");
  if (typeof state === "function" ? receiver !== state || !f : !state.has(receiver)) throw new TypeError("Cannot write private member to an object whose class did not declare it");
  return kind === "a" ? f.call(receiver, value) : f ? f.value = value : state.set(receiver, value), value;
};
var __classPrivateFieldGet2 = function(receiver, state, kind, f) {
  if (kind === "a" && !f) throw new TypeError("Private accessor was defined without a getter");
  if (typeof state === "function" ? receiver !== state || !f : !state.has(receiver)) throw new TypeError("Cannot read private member from an object whose class did not declare it");
  return kind === "m" ? f : kind === "a" ? f.call(receiver) : f ? f.value : state.get(receiver);
};
var _MlKemDecapsulator_instances;
var _MlKemDecapsulator_params;
var _MlKemDecapsulator_destroyed;
var _MlKemDecapsulator_seed;
var _MlKemDecapsulator_key;
var _MlKemDecapsulator_native;
var _MlKemDecapsulator_assertAlive;
var _MlKemDecapsulator_decoded;
var _MlKemDecapsulator_nativeDecap;
function decodeDecapKey(p, b, key, dk) {
  const k = p.k;
  const pk = dk.subarray(384 * k, 384 * k + pkSizeOf(p));
  if (!checkModulus(pk, k)) {
    return false;
  }
  decodeEncapKey(b, key, pk);
  const h = dk.subarray(768 * k + 32, 768 * k + 64);
  if (constantTimeCompare(key.h, h) !== 1) {
    return false;
  }
  for (let i = 0; i < k; i++) {
    polyFromBytes(key.sHat[i], dk, i * 384);
  }
  key.z.set(dk.subarray(768 * k + 64, 768 * k + 96));
  return true;
}
function kPkeDecrypt(p, b, sHat, ct, m) {
  const k = p.k;
  const u = b._u;
  const v = b._v;
  const w = b._w;
  const uSize = 32 * p.du * k;
  p.decompressU(u, ct.subarray(0, uSize));
  p.decompressV(v, ct.subarray(uSize));
  for (let i = 0; i < k; i++) {
    ntt(u[i]);
  }
  nttInverse(multiply(w, sHat, u));
  polyToMsg(m, reduce(subtract(v, w)));
}
function decapsInternal(p, b, key, ct) {
  const m = b._msg;
  kPkeDecrypt(p, b, key.sHat, ct, m);
  const [k2, r] = b._g(m, key.h);
  const kBar = b._j(key.z, ct);
  kPkeEncrypt(p, b, key, m, r, b._ct);
  const mask = -constantTimeCompare(ct, b._ct);
  const ss = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    ss[i] = kBar[i] ^ (kBar[i] ^ k2[i]) & mask;
  }
  return ss;
}
var MlKemDecapsulator = class _MlKemDecapsulator {
  constructor(params) {
    _MlKemDecapsulator_instances.add(this);
    _MlKemDecapsulator_params.set(this, void 0);
    _MlKemDecapsulator_destroyed.set(this, false);
    _MlKemDecapsulator_seed.set(this, void 0);
    _MlKemDecapsulator_key.set(this, void 0);
    _MlKemDecapsulator_native.set(this, void 0);
    __classPrivateFieldSet2(this, _MlKemDecapsulator_params, params, "f");
  }
  /** Decapsulates: returns sharedSecret. */
  async decap(ct) {
    try {
      __classPrivateFieldGet2(this, _MlKemDecapsulator_instances, "m", _MlKemDecapsulator_assertAlive).call(this);
      assertBytes(ct, "ct");
      if (byteLengthOf(ct) !== ctSizeOf(__classPrivateFieldGet2(this, _MlKemDecapsulator_params, "f"))) {
        throw new Error("Invalid ct size");
      }
      const copy = copyBytes(ct);
      if (copy.byteLength !== ctSizeOf(__classPrivateFieldGet2(this, _MlKemDecapsulator_params, "f"))) {
        throw new Error("Invalid ct size");
      }
      const native = __classPrivateFieldGet2(this, _MlKemDecapsulator_native, "f");
      if (native !== void 0) {
        const ss = await __classPrivateFieldGet2(this, _MlKemDecapsulator_instances, "m", _MlKemDecapsulator_nativeDecap).call(this, native, copy);
        if (ss !== void 0)
          return ss;
        __classPrivateFieldGet2(this, _MlKemDecapsulator_instances, "m", _MlKemDecapsulator_assertAlive).call(this);
        if (__classPrivateFieldGet2(this, _MlKemDecapsulator_seed, "f") === void 0 && __classPrivateFieldGet2(this, _MlKemDecapsulator_key, "f") === void 0) {
          throw new Error("the Web Cryptography API failed to decapsulate");
        }
        __classPrivateFieldSet2(this, _MlKemDecapsulator_native, void 0, "f");
      }
      const b = baseOf(__classPrivateFieldGet2(this, _MlKemDecapsulator_params, "f"));
      try {
        return decapsInternal(__classPrivateFieldGet2(this, _MlKemDecapsulator_params, "f"), b, __classPrivateFieldGet2(this, _MlKemDecapsulator_instances, "m", _MlKemDecapsulator_decoded).call(this, b), copy);
      } finally {
        b._zero();
      }
    } catch (e) {
      throw new MlKemError(e);
    }
  }
  /** Erases the private key which the instance holds. */
  destroy() {
    __classPrivateFieldSet2(this, _MlKemDecapsulator_destroyed, true, "f");
    __classPrivateFieldSet2(this, _MlKemDecapsulator_native, void 0, "f");
    __classPrivateFieldGet2(this, _MlKemDecapsulator_seed, "f")?.fill(0);
    if (__classPrivateFieldGet2(this, _MlKemDecapsulator_key, "f") !== void 0)
      zeroKey(__classPrivateFieldGet2(this, _MlKemDecapsulator_key, "f"));
  }
  /**
   * Creates a decapsulator which holds a private key: a 64-octet seed, or a
   * decapsulation key of FIPS 203.
   * @internal
   */
  static async _create(params, sk, opts) {
    const decapsulator = new _MlKemDecapsulator(params);
    try {
      assertBytes(sk, "sk");
      const size = byteLengthOf(sk);
      if (size !== SEED_SIZE && size !== skSizeOf(params)) {
        throw new Error("Invalid decapsulation key");
      }
      const subtle = nativeSubtle(ownOption(opts, "useWebCrypto"), params.name);
      const key = copyBytes(sk);
      if (key.byteLength !== size) {
        key.fill(0);
        throw new Error("Invalid decapsulation key");
      }
      const b = baseOf(params);
      if (key.byteLength === SEED_SIZE) {
        __classPrivateFieldSet2(decapsulator, _MlKemDecapsulator_seed, key, "f");
        __classPrivateFieldSet2(decapsulator, _MlKemDecapsulator_native, await importNativeKey(subtle, "raw-seed", key, params.name, "decapsulateBits"), "f");
        if (__classPrivateFieldGet2(decapsulator, _MlKemDecapsulator_native, "f") === void 0) {
          try {
            __classPrivateFieldGet2(decapsulator, _MlKemDecapsulator_instances, "m", _MlKemDecapsulator_decoded).call(decapsulator, b);
          } finally {
            b._zero();
          }
        }
      } else {
        try {
          const decoded = __classPrivateFieldSet2(decapsulator, _MlKemDecapsulator_key, newDecapKey(params.k), "f");
          if (!decodeDecapKey(params, b, decoded, key)) {
            throw new Error("Invalid decapsulation key");
          }
        } finally {
          b._zero();
          key.fill(0);
        }
      }
      return decapsulator;
    } catch (e) {
      decapsulator.destroy();
      throw new MlKemError(e);
    }
  }
  /**
   * Generates a key pair, and creates a decapsulator which holds its private
   * key: [publicKey, decapsulator].
   * @internal
   */
  static async _generate(params, opts) {
    const decapsulator = new _MlKemDecapsulator(params);
    let seed;
    try {
      const subtle = nativeSubtle(ownOption(opts, "useWebCrypto"), params.name);
      const generated = await generateNativeKey(subtle, params.name, pkSizeOf(params));
      if (generated !== void 0) {
        __classPrivateFieldSet2(decapsulator, _MlKemDecapsulator_native, generated[1], "f");
        return [generated[0], decapsulator];
      }
      seed = new Uint8Array(SEED_SIZE);
      getCrypto().getRandomValues(seed);
      const b = baseOf(params);
      let pk;
      try {
        const key = __classPrivateFieldSet2(decapsulator, _MlKemDecapsulator_key, newDecapKey(params.k), "f");
        pk = deriveKey(params, b, key, seed);
      } finally {
        b._zero();
      }
      __classPrivateFieldSet2(decapsulator, _MlKemDecapsulator_native, await importNativeKey(subtle, "raw-seed", seed, params.name, "decapsulateBits"), "f");
      return [pk, decapsulator];
    } catch (e) {
      decapsulator.destroy();
      throw new MlKemError(e);
    } finally {
      seed?.fill(0);
    }
  }
};
_MlKemDecapsulator_params = /* @__PURE__ */ new WeakMap(), _MlKemDecapsulator_destroyed = /* @__PURE__ */ new WeakMap(), _MlKemDecapsulator_seed = /* @__PURE__ */ new WeakMap(), _MlKemDecapsulator_key = /* @__PURE__ */ new WeakMap(), _MlKemDecapsulator_native = /* @__PURE__ */ new WeakMap(), _MlKemDecapsulator_instances = /* @__PURE__ */ new WeakSet(), _MlKemDecapsulator_assertAlive = function _MlKemDecapsulator_assertAlive2() {
  if (__classPrivateFieldGet2(this, _MlKemDecapsulator_destroyed, "f")) {
    throw new Error("the decapsulator has been destroyed");
  }
}, _MlKemDecapsulator_decoded = function _MlKemDecapsulator_decoded2(b) {
  let key = __classPrivateFieldGet2(this, _MlKemDecapsulator_key, "f");
  if (key === void 0) {
    const seed = __classPrivateFieldGet2(this, _MlKemDecapsulator_seed, "f");
    key = __classPrivateFieldSet2(this, _MlKemDecapsulator_key, newDecapKey(__classPrivateFieldGet2(this, _MlKemDecapsulator_params, "f").k), "f");
    deriveKey(__classPrivateFieldGet2(this, _MlKemDecapsulator_params, "f"), b, key, seed);
    seed.fill(0);
    __classPrivateFieldSet2(this, _MlKemDecapsulator_seed, void 0, "f");
  }
  return key;
}, _MlKemDecapsulator_nativeDecap = /** Returns undefined on failure. */
async function _MlKemDecapsulator_nativeDecap2(native, ct) {
  let ss;
  try {
    ss = new Uint8Array(await native.subtle.decapsulateBits({ name: __classPrivateFieldGet2(this, _MlKemDecapsulator_params, "f").name }, native.key, ct));
    if (ss.byteLength === 32)
      return ss;
  } catch {
  }
  ss?.fill(0);
  return void 0;
};

// node_modules/mlkem/esm/src/legacy.js
var __classPrivateFieldSet3 = function(receiver, state, value, kind, f) {
  if (kind === "m") throw new TypeError("Private method is not writable");
  if (kind === "a" && !f) throw new TypeError("Private accessor was defined without a setter");
  if (typeof state === "function" ? receiver !== state || !f : !state.has(receiver)) throw new TypeError("Cannot write private member to an object whose class did not declare it");
  return kind === "a" ? f.call(receiver, value) : f ? f.value = value : state.set(receiver, value), value;
};
var __classPrivateFieldGet3 = function(receiver, state, kind, f) {
  if (kind === "a" && !f) throw new TypeError("Private accessor was defined without a getter");
  if (typeof state === "function" ? receiver !== state || !f : !state.has(receiver)) throw new TypeError("Cannot read private member from an object whose class did not declare it");
  return kind === "m" ? f : kind === "a" ? f.call(receiver) : f ? f.value : state.get(receiver);
};
var _MlKemSync_params;
var _MlKemSync_api;
var _MlKemAsync_instances;
var _MlKemAsync_params;
var _MlKemAsync_impl;
var _MlKemAsync_setup;
function copyOf(value, size, message) {
  const copy = copyBytes(value);
  if (copy.byteLength !== size) {
    copy.fill(0);
    throw new Error(message);
  }
  return copy;
}
var MlKemSync = class {
  constructor(params, api) {
    _MlKemSync_params.set(this, void 0);
    _MlKemSync_api.set(this, void 0);
    __classPrivateFieldSet3(this, _MlKemSync_params, params, "f");
    __classPrivateFieldSet3(this, _MlKemSync_api, api, "f");
  }
  generateKeyPair() {
    const rnd = new Uint8Array(64);
    try {
      __classPrivateFieldGet3(this, _MlKemSync_api, "f").getRandomValues(rnd);
      return deriveKeyPairInternal(__classPrivateFieldGet3(this, _MlKemSync_params, "f"), rnd);
    } catch (e) {
      throw new MlKemError(e);
    } finally {
      rnd.fill(0);
    }
  }
  deriveKeyPair(seed) {
    let copy;
    try {
      if (seed.byteLength !== 64) {
        throw new Error("seed must be 64 bytes in length");
      }
      copy = copyOf(seed, 64, "seed must be 64 bytes in length");
      return deriveKeyPairInternal(__classPrivateFieldGet3(this, _MlKemSync_params, "f"), copy);
    } catch (e) {
      throw new MlKemError(e);
    } finally {
      copy?.fill(0);
    }
  }
  encap(pk, seed) {
    const p = __classPrivateFieldGet3(this, _MlKemSync_params, "f");
    const b = baseOf(p);
    let m;
    try {
      if (pk.length !== pkSizeOf(p)) {
        throw new Error("invalid encapsulation key");
      }
      if (seed == void 0) {
        m = new Uint8Array(32);
        __classPrivateFieldGet3(this, _MlKemSync_api, "f").getRandomValues(m);
      } else {
        if (seed.byteLength !== 32) {
          throw new Error("seed must be 32 bytes in length");
        }
        m = copyOf(seed, 32, "seed must be 32 bytes in length");
      }
      const ek = copyOf(pk, pkSizeOf(p), "invalid encapsulation key");
      if (!checkModulus(ek, p.k)) {
        throw new Error("invalid encapsulation key");
      }
      decodeEncapKey(b, b._key, ek);
      return encapsInternal(p, b, b._key, m);
    } catch (e) {
      throw new MlKemError(e);
    } finally {
      m?.fill(0);
      b._zero();
    }
  }
  decap(ct, sk) {
    const p = __classPrivateFieldGet3(this, _MlKemSync_params, "f");
    const b = baseOf(p);
    let dk;
    try {
      if (ct.byteLength !== ctSizeOf(p)) {
        throw new Error("Invalid ct size");
      }
      if (sk.length !== skSizeOf(p)) {
        throw new Error("Invalid decapsulation key");
      }
      const c = copyOf(ct, ctSizeOf(p), "Invalid ct size");
      dk = copyOf(sk, skSizeOf(p), "Invalid decapsulation key");
      if (!decodeDecapKey(p, b, b._key, dk)) {
        throw new Error("Invalid decapsulation key");
      }
      return decapsInternal(p, b, b._key, c);
    } catch (e) {
      throw new MlKemError(e);
    } finally {
      dk?.fill(0);
      b._zero();
    }
  }
};
_MlKemSync_params = /* @__PURE__ */ new WeakMap(), _MlKemSync_api = /* @__PURE__ */ new WeakMap();
_MlKemAsync_params = /* @__PURE__ */ new WeakMap(), _MlKemAsync_impl = /* @__PURE__ */ new WeakMap(), _MlKemAsync_instances = /* @__PURE__ */ new WeakSet(), _MlKemAsync_setup = function _MlKemAsync_setup2() {
  return __classPrivateFieldSet3(this, _MlKemAsync_impl, __classPrivateFieldGet3(this, _MlKemAsync_impl, "f") ?? new MlKemSync(__classPrivateFieldGet3(this, _MlKemAsync_params, "f"), getCrypto()), "f");
};

// node_modules/mlkem/esm/src/mlKem768.js
function generateMlKem768KeyPair(opts) {
  return generateKeyPair(ML_KEM_768_KEYGEN, opts);
}
function createMlKem768Encapsulator(pk, opts) {
  return MlKemEncapsulator._create(ML_KEM_768_ENCAP, pk, opts);
}
function createMlKem768Decapsulator(sk, opts) {
  return MlKemDecapsulator._create(ML_KEM_768_DECAP, sk, opts);
}

// node_modules/mlkem/esm/src/mlKem1024.js
function generateMlKem1024KeyPair(opts) {
  return generateKeyPair(ML_KEM_1024_KEYGEN, opts);
}
function createMlKem1024Encapsulator(pk, opts) {
  return MlKemEncapsulator._create(ML_KEM_1024_ENCAP, pk, opts);
}
function createMlKem1024Decapsulator(sk, opts) {
  return MlKemDecapsulator._create(ML_KEM_1024_DECAP, sk, opts);
}

// node_modules/@webpqc/mldsa/esm/src/errors.js
var MlDsaError = class extends Error {
  constructor(e) {
    let message;
    if (e instanceof Error) {
      message = e.message;
    } else if (typeof e === "string") {
      message = e;
    } else {
      message = "";
    }
    super(message);
    this.name = this.constructor.name;
  }
};

// node_modules/@webpqc/mldsa/esm/src/consts.js
var N2 = 256;
var Q2 = 8380417;
var Q_INV2 = 58728449;
var D = 13;
var MONT_R = 4193792;
var ROOT_OF_UNITY = 1753;
function mulModQ(a, b) {
  return a * b % Q2;
}
function center(a) {
  return a > (Q2 - 1) / 2 ? a - Q2 : a;
}
var NTT_ZETAS2 = /* @__PURE__ */ (() => {
  const powers = new Array(N2);
  powers[0] = 1;
  for (let i = 1; i < N2; i++) {
    powers[i] = mulModQ(powers[i - 1], ROOT_OF_UNITY);
  }
  const zetas = new Int32Array(N2);
  for (let k = 1; k < N2; k++) {
    let brv = 0;
    for (let b = 0; b < 8; b++) {
      brv |= (k >> b & 1) << 7 - b;
    }
    zetas[k] = center(mulModQ(powers[brv], MONT_R));
  }
  return zetas;
})();
var INV_NTT_F = /* @__PURE__ */ mulModQ(
  /* @__PURE__ */ mulModQ(MONT_R, MONT_R),
  Q2 - (Q2 - 1) / 256
);

// node_modules/@webpqc/mldsa/esm/src/sha3/keccak.js
var typedArrayLength2 = /* @__PURE__ */ (() => Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), "length").get)();
var SHA3_IOTA_LO2 = /* @__PURE__ */ new Uint32Array(24);
var SHA3_IOTA_HI2 = /* @__PURE__ */ new Uint32Array(24);
for (let round = 0, R = 1; round < 24; round++) {
  for (let j = 0; j < 7; j++) {
    R = (R << 1 ^ (R >> 7) * 113) % 256;
    if (R & 2) {
      if (j < 6) {
        SHA3_IOTA_LO2[round] ^= 1 << (1 << j) - 1;
      } else {
        SHA3_IOTA_HI2[round] ^= 1 << 31;
      }
    }
  }
}
var KECCAK_T2 = /* @__PURE__ */ new Uint32Array(50);
function keccakP2(s, rounds = 24) {
  if ((rounds & 1) !== 0) {
    throw new Error("the number of rounds must be even");
  }
  const T = KECCAK_T2;
  for (let round = 24 - rounds; round < 24; round += 2) {
    {
      const c0l = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40];
      const c0h = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
      const c1l = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42];
      const c1h = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
      const c2l = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44];
      const c2h = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
      const c3l = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46];
      const c3h = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
      const c4l = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48];
      const c4h = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];
      const d0l = c4l ^ (c1l << 1 | c1h >>> 31);
      const d0h = c4h ^ (c1h << 1 | c1l >>> 31);
      const d1l = c0l ^ (c2l << 1 | c2h >>> 31);
      const d1h = c0h ^ (c2h << 1 | c2l >>> 31);
      const d2l = c1l ^ (c3l << 1 | c3h >>> 31);
      const d2h = c1h ^ (c3h << 1 | c3l >>> 31);
      const d3l = c2l ^ (c4l << 1 | c4h >>> 31);
      const d3h = c2h ^ (c4h << 1 | c4l >>> 31);
      const d4l = c3l ^ (c0l << 1 | c0h >>> 31);
      const d4h = c3h ^ (c0h << 1 | c0l >>> 31);
      {
        const t0l = s[0] ^ d0l, t0h = s[1] ^ d0h;
        const b0l = t0l, b0h = t0h;
        const t1l = s[12] ^ d1l, t1h = s[13] ^ d1h;
        const b1l = t1h << 12 | t1l >>> 20, b1h = t1l << 12 | t1h >>> 20;
        const t2l = s[24] ^ d2l, t2h = s[25] ^ d2h;
        const b2l = t2h << 11 | t2l >>> 21, b2h = t2l << 11 | t2h >>> 21;
        const t3l = s[36] ^ d3l, t3h = s[37] ^ d3h;
        const b3l = t3l << 21 | t3h >>> 11, b3h = t3h << 21 | t3l >>> 11;
        const t4l = s[48] ^ d4l, t4h = s[49] ^ d4h;
        const b4l = t4l << 14 | t4h >>> 18, b4h = t4h << 14 | t4l >>> 18;
        T[0] = b0l ^ ~b1l & b2l ^ SHA3_IOTA_LO2[round];
        T[1] = b0h ^ ~b1h & b2h ^ SHA3_IOTA_HI2[round];
        T[2] = b1l ^ ~b2l & b3l;
        T[3] = b1h ^ ~b2h & b3h;
        T[4] = b2l ^ ~b3l & b4l;
        T[5] = b2h ^ ~b3h & b4h;
        T[6] = b3l ^ ~b4l & b0l;
        T[7] = b3h ^ ~b4h & b0h;
        T[8] = b4l ^ ~b0l & b1l;
        T[9] = b4h ^ ~b0h & b1h;
      }
      {
        const t0l = s[6] ^ d3l, t0h = s[7] ^ d3h;
        const b0l = t0l << 28 | t0h >>> 4, b0h = t0h << 28 | t0l >>> 4;
        const t1l = s[18] ^ d4l, t1h = s[19] ^ d4h;
        const b1l = t1l << 20 | t1h >>> 12, b1h = t1h << 20 | t1l >>> 12;
        const t2l = s[20] ^ d0l, t2h = s[21] ^ d0h;
        const b2l = t2l << 3 | t2h >>> 29, b2h = t2h << 3 | t2l >>> 29;
        const t3l = s[32] ^ d1l, t3h = s[33] ^ d1h;
        const b3l = t3h << 13 | t3l >>> 19, b3h = t3l << 13 | t3h >>> 19;
        const t4l = s[44] ^ d2l, t4h = s[45] ^ d2h;
        const b4l = t4h << 29 | t4l >>> 3, b4h = t4l << 29 | t4h >>> 3;
        T[10] = b0l ^ ~b1l & b2l;
        T[11] = b0h ^ ~b1h & b2h;
        T[12] = b1l ^ ~b2l & b3l;
        T[13] = b1h ^ ~b2h & b3h;
        T[14] = b2l ^ ~b3l & b4l;
        T[15] = b2h ^ ~b3h & b4h;
        T[16] = b3l ^ ~b4l & b0l;
        T[17] = b3h ^ ~b4h & b0h;
        T[18] = b4l ^ ~b0l & b1l;
        T[19] = b4h ^ ~b0h & b1h;
      }
      {
        const t0l = s[2] ^ d1l, t0h = s[3] ^ d1h;
        const b0l = t0l << 1 | t0h >>> 31, b0h = t0h << 1 | t0l >>> 31;
        const t1l = s[14] ^ d2l, t1h = s[15] ^ d2h;
        const b1l = t1l << 6 | t1h >>> 26, b1h = t1h << 6 | t1l >>> 26;
        const t2l = s[26] ^ d3l, t2h = s[27] ^ d3h;
        const b2l = t2l << 25 | t2h >>> 7, b2h = t2h << 25 | t2l >>> 7;
        const t3l = s[38] ^ d4l, t3h = s[39] ^ d4h;
        const b3l = t3l << 8 | t3h >>> 24, b3h = t3h << 8 | t3l >>> 24;
        const t4l = s[40] ^ d0l, t4h = s[41] ^ d0h;
        const b4l = t4l << 18 | t4h >>> 14, b4h = t4h << 18 | t4l >>> 14;
        T[20] = b0l ^ ~b1l & b2l;
        T[21] = b0h ^ ~b1h & b2h;
        T[22] = b1l ^ ~b2l & b3l;
        T[23] = b1h ^ ~b2h & b3h;
        T[24] = b2l ^ ~b3l & b4l;
        T[25] = b2h ^ ~b3h & b4h;
        T[26] = b3l ^ ~b4l & b0l;
        T[27] = b3h ^ ~b4h & b0h;
        T[28] = b4l ^ ~b0l & b1l;
        T[29] = b4h ^ ~b0h & b1h;
      }
      {
        const t0l = s[8] ^ d4l, t0h = s[9] ^ d4h;
        const b0l = t0l << 27 | t0h >>> 5, b0h = t0h << 27 | t0l >>> 5;
        const t1l = s[10] ^ d0l, t1h = s[11] ^ d0h;
        const b1l = t1h << 4 | t1l >>> 28, b1h = t1l << 4 | t1h >>> 28;
        const t2l = s[22] ^ d1l, t2h = s[23] ^ d1h;
        const b2l = t2l << 10 | t2h >>> 22, b2h = t2h << 10 | t2l >>> 22;
        const t3l = s[34] ^ d2l, t3h = s[35] ^ d2h;
        const b3l = t3l << 15 | t3h >>> 17, b3h = t3h << 15 | t3l >>> 17;
        const t4l = s[46] ^ d3l, t4h = s[47] ^ d3h;
        const b4l = t4h << 24 | t4l >>> 8, b4h = t4l << 24 | t4h >>> 8;
        T[30] = b0l ^ ~b1l & b2l;
        T[31] = b0h ^ ~b1h & b2h;
        T[32] = b1l ^ ~b2l & b3l;
        T[33] = b1h ^ ~b2h & b3h;
        T[34] = b2l ^ ~b3l & b4l;
        T[35] = b2h ^ ~b3h & b4h;
        T[36] = b3l ^ ~b4l & b0l;
        T[37] = b3h ^ ~b4h & b0h;
        T[38] = b4l ^ ~b0l & b1l;
        T[39] = b4h ^ ~b0h & b1h;
      }
      {
        const t0l = s[4] ^ d2l, t0h = s[5] ^ d2h;
        const b0l = t0h << 30 | t0l >>> 2, b0h = t0l << 30 | t0h >>> 2;
        const t1l = s[16] ^ d3l, t1h = s[17] ^ d3h;
        const b1l = t1h << 23 | t1l >>> 9, b1h = t1l << 23 | t1h >>> 9;
        const t2l = s[28] ^ d4l, t2h = s[29] ^ d4h;
        const b2l = t2h << 7 | t2l >>> 25, b2h = t2l << 7 | t2h >>> 25;
        const t3l = s[30] ^ d0l, t3h = s[31] ^ d0h;
        const b3l = t3h << 9 | t3l >>> 23, b3h = t3l << 9 | t3h >>> 23;
        const t4l = s[42] ^ d1l, t4h = s[43] ^ d1h;
        const b4l = t4l << 2 | t4h >>> 30, b4h = t4h << 2 | t4l >>> 30;
        T[40] = b0l ^ ~b1l & b2l;
        T[41] = b0h ^ ~b1h & b2h;
        T[42] = b1l ^ ~b2l & b3l;
        T[43] = b1h ^ ~b2h & b3h;
        T[44] = b2l ^ ~b3l & b4l;
        T[45] = b2h ^ ~b3h & b4h;
        T[46] = b3l ^ ~b4l & b0l;
        T[47] = b3h ^ ~b4h & b0h;
        T[48] = b4l ^ ~b0l & b1l;
        T[49] = b4h ^ ~b0h & b1h;
      }
    }
    {
      const c0l = T[0] ^ T[10] ^ T[20] ^ T[30] ^ T[40];
      const c0h = T[1] ^ T[11] ^ T[21] ^ T[31] ^ T[41];
      const c1l = T[2] ^ T[12] ^ T[22] ^ T[32] ^ T[42];
      const c1h = T[3] ^ T[13] ^ T[23] ^ T[33] ^ T[43];
      const c2l = T[4] ^ T[14] ^ T[24] ^ T[34] ^ T[44];
      const c2h = T[5] ^ T[15] ^ T[25] ^ T[35] ^ T[45];
      const c3l = T[6] ^ T[16] ^ T[26] ^ T[36] ^ T[46];
      const c3h = T[7] ^ T[17] ^ T[27] ^ T[37] ^ T[47];
      const c4l = T[8] ^ T[18] ^ T[28] ^ T[38] ^ T[48];
      const c4h = T[9] ^ T[19] ^ T[29] ^ T[39] ^ T[49];
      const d0l = c4l ^ (c1l << 1 | c1h >>> 31);
      const d0h = c4h ^ (c1h << 1 | c1l >>> 31);
      const d1l = c0l ^ (c2l << 1 | c2h >>> 31);
      const d1h = c0h ^ (c2h << 1 | c2l >>> 31);
      const d2l = c1l ^ (c3l << 1 | c3h >>> 31);
      const d2h = c1h ^ (c3h << 1 | c3l >>> 31);
      const d3l = c2l ^ (c4l << 1 | c4h >>> 31);
      const d3h = c2h ^ (c4h << 1 | c4l >>> 31);
      const d4l = c3l ^ (c0l << 1 | c0h >>> 31);
      const d4h = c3h ^ (c0h << 1 | c0l >>> 31);
      {
        const t0l = T[0] ^ d0l, t0h = T[1] ^ d0h;
        const b0l = t0l, b0h = t0h;
        const t1l = T[12] ^ d1l, t1h = T[13] ^ d1h;
        const b1l = t1h << 12 | t1l >>> 20, b1h = t1l << 12 | t1h >>> 20;
        const t2l = T[24] ^ d2l, t2h = T[25] ^ d2h;
        const b2l = t2h << 11 | t2l >>> 21, b2h = t2l << 11 | t2h >>> 21;
        const t3l = T[36] ^ d3l, t3h = T[37] ^ d3h;
        const b3l = t3l << 21 | t3h >>> 11, b3h = t3h << 21 | t3l >>> 11;
        const t4l = T[48] ^ d4l, t4h = T[49] ^ d4h;
        const b4l = t4l << 14 | t4h >>> 18, b4h = t4h << 14 | t4l >>> 18;
        s[0] = b0l ^ ~b1l & b2l ^ SHA3_IOTA_LO2[round + 1];
        s[1] = b0h ^ ~b1h & b2h ^ SHA3_IOTA_HI2[round + 1];
        s[2] = b1l ^ ~b2l & b3l;
        s[3] = b1h ^ ~b2h & b3h;
        s[4] = b2l ^ ~b3l & b4l;
        s[5] = b2h ^ ~b3h & b4h;
        s[6] = b3l ^ ~b4l & b0l;
        s[7] = b3h ^ ~b4h & b0h;
        s[8] = b4l ^ ~b0l & b1l;
        s[9] = b4h ^ ~b0h & b1h;
      }
      {
        const t0l = T[6] ^ d3l, t0h = T[7] ^ d3h;
        const b0l = t0l << 28 | t0h >>> 4, b0h = t0h << 28 | t0l >>> 4;
        const t1l = T[18] ^ d4l, t1h = T[19] ^ d4h;
        const b1l = t1l << 20 | t1h >>> 12, b1h = t1h << 20 | t1l >>> 12;
        const t2l = T[20] ^ d0l, t2h = T[21] ^ d0h;
        const b2l = t2l << 3 | t2h >>> 29, b2h = t2h << 3 | t2l >>> 29;
        const t3l = T[32] ^ d1l, t3h = T[33] ^ d1h;
        const b3l = t3h << 13 | t3l >>> 19, b3h = t3l << 13 | t3h >>> 19;
        const t4l = T[44] ^ d2l, t4h = T[45] ^ d2h;
        const b4l = t4h << 29 | t4l >>> 3, b4h = t4l << 29 | t4h >>> 3;
        s[10] = b0l ^ ~b1l & b2l;
        s[11] = b0h ^ ~b1h & b2h;
        s[12] = b1l ^ ~b2l & b3l;
        s[13] = b1h ^ ~b2h & b3h;
        s[14] = b2l ^ ~b3l & b4l;
        s[15] = b2h ^ ~b3h & b4h;
        s[16] = b3l ^ ~b4l & b0l;
        s[17] = b3h ^ ~b4h & b0h;
        s[18] = b4l ^ ~b0l & b1l;
        s[19] = b4h ^ ~b0h & b1h;
      }
      {
        const t0l = T[2] ^ d1l, t0h = T[3] ^ d1h;
        const b0l = t0l << 1 | t0h >>> 31, b0h = t0h << 1 | t0l >>> 31;
        const t1l = T[14] ^ d2l, t1h = T[15] ^ d2h;
        const b1l = t1l << 6 | t1h >>> 26, b1h = t1h << 6 | t1l >>> 26;
        const t2l = T[26] ^ d3l, t2h = T[27] ^ d3h;
        const b2l = t2l << 25 | t2h >>> 7, b2h = t2h << 25 | t2l >>> 7;
        const t3l = T[38] ^ d4l, t3h = T[39] ^ d4h;
        const b3l = t3l << 8 | t3h >>> 24, b3h = t3h << 8 | t3l >>> 24;
        const t4l = T[40] ^ d0l, t4h = T[41] ^ d0h;
        const b4l = t4l << 18 | t4h >>> 14, b4h = t4h << 18 | t4l >>> 14;
        s[20] = b0l ^ ~b1l & b2l;
        s[21] = b0h ^ ~b1h & b2h;
        s[22] = b1l ^ ~b2l & b3l;
        s[23] = b1h ^ ~b2h & b3h;
        s[24] = b2l ^ ~b3l & b4l;
        s[25] = b2h ^ ~b3h & b4h;
        s[26] = b3l ^ ~b4l & b0l;
        s[27] = b3h ^ ~b4h & b0h;
        s[28] = b4l ^ ~b0l & b1l;
        s[29] = b4h ^ ~b0h & b1h;
      }
      {
        const t0l = T[8] ^ d4l, t0h = T[9] ^ d4h;
        const b0l = t0l << 27 | t0h >>> 5, b0h = t0h << 27 | t0l >>> 5;
        const t1l = T[10] ^ d0l, t1h = T[11] ^ d0h;
        const b1l = t1h << 4 | t1l >>> 28, b1h = t1l << 4 | t1h >>> 28;
        const t2l = T[22] ^ d1l, t2h = T[23] ^ d1h;
        const b2l = t2l << 10 | t2h >>> 22, b2h = t2h << 10 | t2l >>> 22;
        const t3l = T[34] ^ d2l, t3h = T[35] ^ d2h;
        const b3l = t3l << 15 | t3h >>> 17, b3h = t3h << 15 | t3l >>> 17;
        const t4l = T[46] ^ d3l, t4h = T[47] ^ d3h;
        const b4l = t4h << 24 | t4l >>> 8, b4h = t4l << 24 | t4h >>> 8;
        s[30] = b0l ^ ~b1l & b2l;
        s[31] = b0h ^ ~b1h & b2h;
        s[32] = b1l ^ ~b2l & b3l;
        s[33] = b1h ^ ~b2h & b3h;
        s[34] = b2l ^ ~b3l & b4l;
        s[35] = b2h ^ ~b3h & b4h;
        s[36] = b3l ^ ~b4l & b0l;
        s[37] = b3h ^ ~b4h & b0h;
        s[38] = b4l ^ ~b0l & b1l;
        s[39] = b4h ^ ~b0h & b1h;
      }
      {
        const t0l = T[4] ^ d2l, t0h = T[5] ^ d2h;
        const b0l = t0h << 30 | t0l >>> 2, b0h = t0l << 30 | t0h >>> 2;
        const t1l = T[16] ^ d3l, t1h = T[17] ^ d3h;
        const b1l = t1h << 23 | t1l >>> 9, b1h = t1l << 23 | t1h >>> 9;
        const t2l = T[28] ^ d4l, t2h = T[29] ^ d4h;
        const b2l = t2h << 7 | t2l >>> 25, b2h = t2l << 7 | t2h >>> 25;
        const t3l = T[30] ^ d0l, t3h = T[31] ^ d0h;
        const b3l = t3h << 9 | t3l >>> 23, b3h = t3l << 9 | t3h >>> 23;
        const t4l = T[42] ^ d1l, t4h = T[43] ^ d1h;
        const b4l = t4l << 2 | t4h >>> 30, b4h = t4h << 2 | t4l >>> 30;
        s[40] = b0l ^ ~b1l & b2l;
        s[41] = b0h ^ ~b1h & b2h;
        s[42] = b1l ^ ~b2l & b3l;
        s[43] = b1h ^ ~b2h & b3h;
        s[44] = b2l ^ ~b3l & b4l;
        s[45] = b2h ^ ~b3h & b4h;
        s[46] = b3l ^ ~b4l & b0l;
        s[47] = b3h ^ ~b4h & b0h;
        s[48] = b4l ^ ~b0l & b1l;
        s[49] = b4h ^ ~b0h & b1h;
      }
    }
  }
  T.fill(0);
}
var isLE2 = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
function swap32IfBE2(arr) {
  if (isLE2)
    return;
  for (let i = 0; i < arr.length; i++) {
    const word = arr[i];
    arr[i] = word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
  }
}
var KeccakCore2 = class {
  // NOTE: we accept arguments in bytes instead of bits here.
  constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
    Object.defineProperty(this, "state", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "pos", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: 0
    });
    Object.defineProperty(this, "posOut", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: 0
    });
    Object.defineProperty(this, "finished", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: false
    });
    Object.defineProperty(this, "state32", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "blockLen", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "suffix", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "outputLen", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "enableXOF", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "rounds", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    this.blockLen = blockLen;
    this.suffix = suffix;
    this.outputLen = outputLen;
    this.enableXOF = enableXOF;
    this.rounds = rounds;
    this.state = new Uint8Array(200);
    this.state32 = new Uint32Array(this.state.buffer);
  }
  /** Resets instance to initial (empty) state for reuse. */
  reset() {
    this.state.fill(0);
    this.pos = 0;
    this.posOut = 0;
    this.finished = false;
  }
  keccak() {
    swap32IfBE2(this.state32);
    keccakP2(this.state32, this.rounds);
    swap32IfBE2(this.state32);
    this.posOut = 0;
    this.pos = 0;
  }
  /** Absorbs data. Caller must ensure valid state and input. */
  updateUnsafe(data) {
    const { blockLen, state } = this;
    const len = typedArrayLength2.call(data);
    for (let pos = 0; pos < len; ) {
      const take = Math.min(blockLen - this.pos, len - pos);
      for (let i = 0; i < take; i++)
        state[this.pos++] ^= data[pos++];
      if (this.pos === blockLen)
        this.keccak();
    }
    return this;
  }
  finish() {
    if (this.finished)
      return;
    this.finished = true;
    const { state, suffix, pos, blockLen } = this;
    state[pos] ^= suffix;
    if ((suffix & 128) !== 0 && pos === blockLen - 1)
      this.keccak();
    state[blockLen - 1] ^= 128;
    this.keccak();
  }
  /** Squeezes into `out`. Caller must ensure valid state and output. */
  writeIntoUnsafe(out) {
    this.finish();
    const bufferOut = this.state;
    const { blockLen } = this;
    for (let pos = 0, len = out.length; pos < len; ) {
      if (this.posOut >= blockLen)
        this.keccak();
      const take = Math.min(blockLen - this.posOut, len - pos);
      out.set(bufferOut.subarray(this.posOut, this.posOut + take), pos);
      this.posOut += take;
      pos += take;
    }
    return out;
  }
};

// node_modules/@webpqc/mldsa/esm/src/poly.js
function newPolyVec2(size) {
  const v = new Array(size);
  for (let i = 0; i < size; i++) {
    v[i] = new Int32Array(N2);
  }
  return v;
}
function zeroPolyVec2(v) {
  for (let i = 0; i < v.length; i++) {
    v[i].fill(0);
  }
}
function mulHi(a, b) {
  const al = a & 65535;
  const ah = a >> 16;
  const bl = b & 65535;
  const bh = b >> 16;
  const lh = Math.imul(al, bh);
  const hl = Math.imul(ah, bl);
  const mid = (Math.imul(al, bl) >>> 16) + (lh & 65535) + (hl & 65535);
  return Math.imul(ah, bh) + (lh >> 16) + (hl >> 16) + (mid >>> 16) | 0;
}
function montgomeryMul(a, b) {
  const t = Math.imul(Math.imul(a, b), Q_INV2);
  return mulHi(a, b) - mulHi(t, Q2);
}
function reduce2(a) {
  for (let i = 0; i < N2; i++) {
    a[i] -= Math.imul(a[i] + (1 << 22) >> 23, Q2);
  }
}
function ntt2(a) {
  let k = 0;
  for (let len = 128; len > 0; len >>= 1) {
    for (let start = 0; start < N2; start += 2 * len) {
      const zeta = NTT_ZETAS2[++k];
      for (let j = start; j < start + len; j++) {
        const t = montgomeryMul(zeta, a[j + len]);
        a[j + len] = a[j] - t;
        a[j] = a[j] + t;
      }
    }
  }
}
function invNtt(a) {
  let k = N2;
  for (let len = 1; len < N2; len <<= 1) {
    for (let start = 0; start < N2; start += 2 * len) {
      const zeta = -NTT_ZETAS2[--k];
      for (let j = start; j < start + len; j++) {
        const t = a[j];
        a[j] = t + a[j + len];
        a[j + len] = montgomeryMul(zeta, t - a[j + len]);
      }
    }
  }
  for (let j = 0; j < N2; j++) {
    a[j] = montgomeryMul(INV_NTT_F, a[j]);
  }
}
function pointwiseMul(out, a, b) {
  for (let i = 0; i < N2; i++) {
    out[i] = montgomeryMul(a[i], b[i]);
  }
}
function matrixRowMul(out, row, v) {
  pointwiseMul(out, row[0], v[0]);
  for (let j = 1; j < v.length; j++) {
    const r = row[j];
    const p = v[j];
    for (let i = 0; i < N2; i++) {
      out[i] += montgomeryMul(r[i], p[i]);
    }
  }
}
function exceeds(a, bound) {
  for (let i = 0; i < N2; i++) {
    let t = a[i] >> 31;
    t = a[i] - (t & 2 * a[i]);
    if (t >= bound) {
      return true;
    }
  }
  return false;
}
function highBits(a, gamma2) {
  let a1 = a + 127 >> 7;
  if (gamma2 === (Q2 - 1) / 32) {
    a1 = a1 * 1025 + (1 << 21) >> 22;
    a1 &= 15;
  } else {
    a1 = a1 * 11275 + (1 << 23) >> 24;
    a1 ^= 43 - a1 >> 31 & a1;
  }
  return a1;
}
function lowBits(a, a1, gamma2) {
  let a0 = a - a1 * 2 * gamma2;
  a0 -= (Q2 - 1) / 2 - a0 >> 31 & Q2;
  return a0;
}
function makeHint(a0, a1, gamma2) {
  return a0 > gamma2 || a0 < -gamma2 || a0 === -gamma2 && a1 !== 0 ? 1 : 0;
}
function useHint(a, hint, gamma2) {
  const a1 = highBits(a, gamma2);
  if (hint === 0) {
    return a1;
  }
  const a0 = lowBits(a, a1, gamma2);
  if (gamma2 === (Q2 - 1) / 32) {
    return a0 > 0 ? a1 + 1 & 15 : a1 - 1 & 15;
  }
  if (a0 > 0) {
    return a1 === 43 ? 0 : a1 + 1;
  }
  return a1 === 0 ? 43 : a1 - 1;
}
function simpleBitPack(out, off, a, bits) {
  let acc = 0;
  let accBits = 0;
  for (let i = 0; i < N2; i++) {
    acc |= a[i] << accBits;
    accBits += bits;
    while (accBits >= 8) {
      out[off++] = acc & 255;
      acc >>>= 8;
      accBits -= 8;
    }
  }
}
function simpleBitUnpack(out, a, off, bits) {
  const mask = (1 << bits) - 1;
  let acc = 0;
  let accBits = 0;
  for (let i = 0; i < N2; i++) {
    while (accBits < bits) {
      acc |= a[off++] << accBits;
      accBits += 8;
    }
    out[i] = acc & mask;
    acc >>>= bits;
    accBits -= bits;
  }
}
function bitPack(out, off, a, bits, b) {
  let acc = 0;
  let accBits = 0;
  for (let i = 0; i < N2; i++) {
    acc |= b - a[i] << accBits;
    accBits += bits;
    while (accBits >= 8) {
      out[off++] = acc & 255;
      acc >>>= 8;
      accBits -= 8;
    }
  }
}
function bitUnpack(out, a, off, bits, b) {
  const mask = (1 << bits) - 1;
  let acc = 0;
  let accBits = 0;
  let bad = 0;
  for (let i = 0; i < N2; i++) {
    while (accBits < bits) {
      acc |= a[off++] << accBits;
      accBits += 8;
    }
    const v = acc & mask;
    bad |= 2 * b - v >>> 31;
    out[i] = b - v;
    acc >>>= bits;
    accBits -= bits;
  }
  return bad;
}

// node_modules/@webpqc/mldsa/esm/src/utils.js
var typedArrayName2 = /* @__PURE__ */ (() => Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), Symbol.toStringTag).get)();
var typedArrayByteLength2 = /* @__PURE__ */ (() => Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), "byteLength").get)();
function byteLengthOf2(value) {
  return typedArrayByteLength2.call(value);
}
function assertBytes2(value, name) {
  if (typedArrayName2.call(value) !== "Uint8Array") {
    throw new Error(`${name} must be a Uint8Array`);
  }
}
function copyBytes2(value) {
  return new Uint8Array(value);
}

// node_modules/@webpqc/mldsa/esm/src/mlDsaBase.js
var SHAKE128_RATE = 168;
var SHAKE256_RATE = 136;
var SEED_SIZE2 = 32;
var TR_SIZE = 64;
var MU_SIZE = 64;
var T1_BITS = 10;
var T1_POLY_SIZE = N2 * T1_BITS / 8;
var T0_POLY_SIZE = N2 * D / 8;
var MAX_CONTEXT_SIZE = 255;
var MlDsaBase = class {
  constructor(params) {
    Object.defineProperty(this, "_name", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_k", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_l", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_eta", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_tau", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_gamma1", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_gamma2", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_omega", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_cTildeSize", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_beta", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_etaBits", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_zBits", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_w1Bits", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_etaPolySize", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_zPolySize", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_w1PolySize", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_pkSize", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_skSize", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_sigSize", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_shake128", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new KeccakCore2(SHAKE128_RATE, 31, 32, true)
    });
    Object.defineProperty(this, "_shake256", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new KeccakCore2(SHAKE256_RATE, 31, 32, true)
    });
    Object.defineProperty(this, "_block128", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new Uint8Array(SHAKE128_RATE)
    });
    Object.defineProperty(this, "_block256", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new Uint8Array(SHAKE256_RATE)
    });
    Object.defineProperty(this, "_nonceBuf", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new Uint8Array(2)
    });
    this._name = params.name;
    this._k = params.k;
    this._l = params.l;
    this._eta = params.eta;
    this._tau = params.tau;
    this._gamma1 = 1 << params.gamma1Bits;
    this._gamma2 = params.gamma2;
    this._omega = params.omega;
    this._cTildeSize = params.cTildeSize;
    this._beta = this._tau * this._eta;
    this._etaBits = this._eta === 2 ? 3 : 4;
    this._zBits = params.gamma1Bits + 1;
    this._w1Bits = this._gamma2 === (Q2 - 1) / 88 ? 6 : 4;
    this._etaPolySize = N2 * this._etaBits / 8;
    this._zPolySize = N2 * this._zBits / 8;
    this._w1PolySize = N2 * this._w1Bits / 8;
    this._pkSize = SEED_SIZE2 + this._k * T1_POLY_SIZE;
    this._skSize = 2 * SEED_SIZE2 + TR_SIZE + (this._l + this._k) * this._etaPolySize + this._k * T0_POLY_SIZE;
    this._sigSize = this._cTildeSize + this._l * this._zPolySize + this._omega + this._k;
  }
  /**
   * Computes mu = H(tr || 0 || |ctx| || ctx || M, 64), the message
   * representative for the pure ML-DSA (FIPS 204, Algorithm 2 and 7).
   */
  _computeMu(out, tr, msg, ctx) {
    this._h(out, tr, Uint8Array.of(0, byteLengthOf2(ctx)), ctx, msg);
  }
  _checkContext(ctx) {
    if (ctx === void 0) {
      return new Uint8Array(0);
    }
    assertBytes2(ctx, "context");
    if (byteLengthOf2(ctx) > MAX_CONTEXT_SIZE) {
      throw new Error("context must be at most 255 bytes in length");
    }
    const copy = new Uint8Array(ctx);
    if (copy.byteLength > MAX_CONTEXT_SIZE) {
      throw new Error("context must be at most 255 bytes in length");
    }
    return copy;
  }
  // H: SHAKE256 over the concatenation of `inputs`, filling `out`.
  _h(out, ...inputs) {
    this._shake256.reset();
    for (let i = 0; i < inputs.length; i++) {
      this._shake256.updateUnsafe(inputs[i]);
    }
    this._shake256.writeIntoUnsafe(out);
  }
  _zeroHashes() {
    this._shake128.reset();
    this._shake256.reset();
    this._block128.fill(0);
    this._block256.fill(0);
    this._nonceBuf.fill(0);
  }
  /**
   * ExpandA (FIPS 204, Algorithm 32): samples the k x l matrix A in the NTT
   * domain from rho.
   */
  _expandA(rho) {
    const a = new Array(this._k);
    for (let r = 0; r < this._k; r++) {
      a[r] = newPolyVec2(this._l);
      for (let s = 0; s < this._l; s++) {
        this._rejNttPoly(a[r][s], rho, s, r);
      }
    }
    return a;
  }
  // RejNTTPoly (FIPS 204, Algorithm 30)
  _rejNttPoly(out, rho, s, r) {
    const buf = this._block128;
    this._nonceBuf[0] = s;
    this._nonceBuf[1] = r;
    this._shake128.reset();
    this._shake128.updateUnsafe(rho).updateUnsafe(this._nonceBuf);
    let ctr = 0;
    while (ctr < N2) {
      this._shake128.writeIntoUnsafe(buf);
      for (let pos = 0; pos < SHAKE128_RATE && ctr < N2; pos += 3) {
        const t = buf[pos] | buf[pos + 1] << 8 | (buf[pos + 2] & 127) << 16;
        if (t < Q2) {
          out[ctr++] = t;
        }
      }
    }
  }
  // SampleInBall (FIPS 204, Algorithm 29)
  _sampleInBall(c, cTilde) {
    const buf = this._block256;
    this._shake256.reset();
    this._shake256.updateUnsafe(cTilde);
    this._shake256.writeIntoUnsafe(buf);
    const signsLo = buf[0] | buf[1] << 8 | buf[2] << 16 | buf[3] << 24;
    const signsHi = buf[4] | buf[5] << 8 | buf[6] << 16 | buf[7] << 24;
    let pos = 8;
    c.fill(0);
    for (let i = N2 - this._tau; i < N2; i++) {
      let j;
      do {
        if (pos >= SHAKE256_RATE) {
          this._shake256.writeIntoUnsafe(buf);
          pos = 0;
        }
        j = buf[pos++];
      } while (j > i);
      const n = i - (N2 - this._tau);
      const sign = n < 32 ? signsLo >>> n & 1 : signsHi >>> n - 32 & 1;
      c[i] = c[j];
      c[j] = 1 - 2 * sign;
    }
  }
};

// node_modules/@webpqc/mldsa/esm/_dnt.shims.js
var dntGlobals2 = {};
var dntGlobalThis2 = createMergeProxy2(globalThis, dntGlobals2);
function createMergeProxy2(baseObj, extObj) {
  return new Proxy(baseObj, {
    get(_target, prop, _receiver) {
      if (prop in extObj) {
        return extObj[prop];
      } else {
        return baseObj[prop];
      }
    },
    set(_target, prop, value) {
      if (prop in extObj) {
        delete extObj[prop];
      }
      baseObj[prop] = value;
      return true;
    },
    deleteProperty(_target, prop) {
      let success = false;
      if (prop in extObj) {
        delete extObj[prop];
        success = true;
      }
      if (prop in baseObj) {
        delete baseObj[prop];
        success = true;
      }
      return success;
    },
    ownKeys(_target) {
      const baseKeys = Reflect.ownKeys(baseObj);
      const extKeys = Reflect.ownKeys(extObj);
      const extKeysSet = new Set(extKeys);
      return [...baseKeys.filter((k) => !extKeysSet.has(k)), ...extKeys];
    },
    defineProperty(_target, prop, desc) {
      if (prop in extObj) {
        delete extObj[prop];
      }
      Reflect.defineProperty(baseObj, prop, desc);
      return true;
    },
    getOwnPropertyDescriptor(_target, prop) {
      if (prop in extObj) {
        return Reflect.getOwnPropertyDescriptor(extObj, prop);
      } else {
        return Reflect.getOwnPropertyDescriptor(baseObj, prop);
      }
    },
    has(_target, prop) {
      return prop in extObj || prop in baseObj;
    }
  });
}

// node_modules/@webpqc/mldsa/esm/src/native.js
function nativeByDefault2(g = dntGlobalThis2) {
  const node = g.process?.versions?.node;
  if (node === void 0 || g.Bun !== void 0 || g.Deno !== void 0) {
    return true;
  }
  const [major, minor] = node.split(".").map(Number);
  return major >= 27 || major === 26 && minor >= 12 || major === 24 && minor >= 23;
}
function nativeSubtle2(option) {
  if (option === false)
    return void 0;
  if (option !== true && (option ?? "auto") !== "auto") {
    throw new Error('useWebCrypto must be a boolean or "auto"');
  }
  if (option !== true && !nativeByDefault2())
    return void 0;
  return dntGlobalThis2.crypto?.subtle;
}
async function importNativeKey2(subtle, format, key, name, usage) {
  if (subtle === void 0)
    return void 0;
  try {
    return await subtle.importKey(
      // not in the type definitions of TypeScript yet
      format,
      key,
      { name },
      false,
      [usage]
    );
  } catch {
    return void 0;
  }
}
function nativeParams(name, context) {
  return context.byteLength === 0 ? { name } : { name, context };
}

// node_modules/@webpqc/mldsa/esm/src/mlDsaSigner.js
var __classPrivateFieldGet4 = function(receiver, state, kind, f) {
  if (kind === "a" && !f) throw new TypeError("Private accessor was defined without a getter");
  if (typeof state === "function" ? receiver !== state || !f : !state.has(receiver)) throw new TypeError("Cannot read private member from an object whose class did not declare it");
  return kind === "m" ? f : kind === "a" ? f.call(receiver) : f ? f.value : state.get(receiver);
};
var __classPrivateFieldSet4 = function(receiver, state, value, kind, f) {
  if (kind === "m") throw new TypeError("Private method is not writable");
  if (kind === "a" && !f) throw new TypeError("Private accessor was defined without a setter");
  if (typeof state === "function" ? receiver !== state || !f : !state.has(receiver)) throw new TypeError("Cannot write private member to an object whose class did not declare it");
  return kind === "a" ? f.call(receiver, value) : f ? f.value = value : state.set(receiver, value), value;
};
var _MlDsaSigner_instances;
var _MlDsaSigner_hasKey;
var _MlDsaSigner_a;
var _MlDsaSigner_key;
var _MlDsaSigner_tr;
var _MlDsaSigner_s1;
var _MlDsaSigner_s2;
var _MlDsaSigner_t0;
var _MlDsaSigner_native;
var _MlDsaSigner_nativeNoContext;
var _MlDsaSigner_nativeFor;
var _MlDsaSigner_nativeSign;
var _MlDsaSigner_importKey;
var RHO_PRIME_SIZE = 64;
function getCrypto2() {
  if (globalThis.crypto === void 0) {
    throw new Error("Web Crypto API is not available");
  }
  return globalThis.crypto;
}
var MlDsaSigner = class _MlDsaSigner extends MlDsaBase {
  constructor(params, api) {
    super(params);
    _MlDsaSigner_instances.add(this);
    Object.defineProperty(this, "_api", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    _MlDsaSigner_hasKey.set(this, false);
    _MlDsaSigner_a.set(this, []);
    _MlDsaSigner_key.set(this, new Uint8Array(SEED_SIZE2));
    _MlDsaSigner_tr.set(this, new Uint8Array(TR_SIZE));
    _MlDsaSigner_s1.set(this, []);
    _MlDsaSigner_s2.set(this, []);
    _MlDsaSigner_t0.set(this, []);
    _MlDsaSigner_native.set(this, void 0);
    _MlDsaSigner_nativeNoContext.set(this, false);
    this._api = api;
  }
  /** Signs a message: returns signature. */
  async sign(msg, opts) {
    let generated;
    const mu = new Uint8Array(MU_SIZE);
    try {
      if (!__classPrivateFieldGet4(this, _MlDsaSigner_hasKey, "f")) {
        throw new Error("the signer has been destroyed");
      }
      assertBytes2(msg, "msg");
      const ctx = this._checkContext(opts?.context);
      let rnd = opts?.seed;
      const native = rnd === void 0 ? __classPrivateFieldGet4(this, _MlDsaSigner_instances, "m", _MlDsaSigner_nativeFor).call(this, ctx) : void 0;
      if (native !== void 0) {
        msg = copyBytes2(msg);
        const sig = await __classPrivateFieldGet4(this, _MlDsaSigner_instances, "m", _MlDsaSigner_nativeSign).call(this, native, msg, ctx);
        if (sig !== void 0)
          return sig;
        if (!__classPrivateFieldGet4(this, _MlDsaSigner_hasKey, "f")) {
          throw new Error("the signer has been destroyed");
        }
      }
      if (rnd === void 0) {
        rnd = generated = new Uint8Array(SEED_SIZE2);
        this._api.getRandomValues(rnd);
      } else {
        assertBytes2(rnd, "seed");
        if (byteLengthOf2(rnd) !== SEED_SIZE2) {
          throw new Error("seed must be 32 bytes in length");
        }
      }
      this._computeMu(mu, __classPrivateFieldGet4(this, _MlDsaSigner_tr, "f"), msg, ctx);
      return this._signMu(mu, rnd);
    } catch (e) {
      throw new MlDsaError(e);
    } finally {
      generated?.fill(0);
      mu.fill(0);
      this._zeroHashes();
    }
  }
  /** Erases the private key which the instance holds. */
  destroy() {
    __classPrivateFieldSet4(this, _MlDsaSigner_hasKey, false, "f");
    __classPrivateFieldSet4(this, _MlDsaSigner_native, void 0, "f");
    __classPrivateFieldGet4(this, _MlDsaSigner_key, "f").fill(0);
    __classPrivateFieldGet4(this, _MlDsaSigner_tr, "f").fill(0);
    zeroPolyVec2(__classPrivateFieldGet4(this, _MlDsaSigner_s1, "f"));
    zeroPolyVec2(__classPrivateFieldGet4(this, _MlDsaSigner_s2, "f"));
    zeroPolyVec2(__classPrivateFieldGet4(this, _MlDsaSigner_t0, "f"));
    for (const row of __classPrivateFieldGet4(this, _MlDsaSigner_a, "f"))
      zeroPolyVec2(row);
  }
  /**
   * What the instance holds of the private key, not copied. The tests of the
   * internal interfaces of FIPS 204 and of destroy() need it.
   * @internal
   */
  _keyMaterial() {
    return {
      key: __classPrivateFieldGet4(this, _MlDsaSigner_key, "f"),
      tr: __classPrivateFieldGet4(this, _MlDsaSigner_tr, "f"),
      s1: __classPrivateFieldGet4(this, _MlDsaSigner_s1, "f"),
      s2: __classPrivateFieldGet4(this, _MlDsaSigner_s2, "f"),
      t0: __classPrivateFieldGet4(this, _MlDsaSigner_t0, "f")
    };
  }
  /**
   * Creates a signer which holds a private key: a 32-octet seed, or a
   * private key in the expanded form of FIPS 204.
   * @internal
   */
  static async _create(params, sk, opts) {
    let signer;
    let key;
    let expanded;
    try {
      signer = new _MlDsaSigner(params, getCrypto2());
      assertBytes2(sk, "sk");
      const size = byteLengthOf2(sk);
      if (size !== SEED_SIZE2 && size !== signer._skSize) {
        throw new Error("invalid private key");
      }
      const subtle = nativeSubtle2(opts?.useWebCrypto);
      key = copyBytes2(sk);
      if (key.byteLength === SEED_SIZE2) {
        expanded = signer._keyGenInternal(key)[1];
        __classPrivateFieldGet4(signer, _MlDsaSigner_instances, "m", _MlDsaSigner_importKey).call(signer, expanded);
        const native = await importNativeKey2(subtle, "raw-seed", key, params.name, "sign");
        if (subtle !== void 0 && native !== void 0) {
          __classPrivateFieldSet4(signer, _MlDsaSigner_native, { subtle, key: native }, "f");
        }
      } else if (key.byteLength === signer._skSize) {
        __classPrivateFieldGet4(signer, _MlDsaSigner_instances, "m", _MlDsaSigner_importKey).call(signer, key);
      } else {
        throw new Error("invalid private key");
      }
      return signer;
    } catch (e) {
      signer?.destroy();
      throw new MlDsaError(e);
    } finally {
      key?.fill(0);
      expanded?.fill(0);
      signer?._zeroHashes();
    }
  }
  /**
   * Generates a keypair [publicKey, privateKey], whose private key is a
   * 32-octet seed.
   * @internal
   */
  // deno-lint-ignore require-await
  static async _generateKeyPair(params) {
    const xi = new Uint8Array(SEED_SIZE2);
    try {
      const api = getCrypto2();
      api.getRandomValues(xi);
      const [pk, expanded] = new _MlDsaSigner(params, api)._keyGenInternal(xi);
      expanded.fill(0);
      return [pk, xi];
    } catch (e) {
      xi.fill(0);
      throw new MlDsaError(e);
    }
  }
  /**
   * Derives a keypair [publicKey, privateKey] from a 32-octet seed, which is
   * the private key itself.
   * @internal
   */
  // deno-lint-ignore require-await
  static async _deriveKeyPair(params, seed) {
    let xi;
    try {
      xi = _MlDsaSigner._copySeed(seed);
      const [pk, expanded] = new _MlDsaSigner(params, getCrypto2())._keyGenInternal(xi);
      expanded.fill(0);
      return [pk, xi];
    } catch (e) {
      xi?.fill(0);
      throw new MlDsaError(e);
    }
  }
  /**
   * Expands a 32-octet seed to the private key in the expanded form of
   * FIPS 204.
   * @internal
   */
  // deno-lint-ignore require-await
  static async _expandPrivateKey(params, seed) {
    let xi;
    try {
      xi = _MlDsaSigner._copySeed(seed);
      return new _MlDsaSigner(params, getCrypto2())._keyGenInternal(xi)[1];
    } catch (e) {
      throw new MlDsaError(e);
    } finally {
      xi?.fill(0);
    }
  }
  // A copy of a seed given by the caller, after validating its type and
  // length.
  static _copySeed(seed) {
    assertBytes2(seed, "seed");
    if (byteLengthOf2(seed) !== SEED_SIZE2) {
      throw new Error("seed must be 32 bytes in length");
    }
    const xi = copyBytes2(seed);
    if (xi.byteLength !== SEED_SIZE2) {
      xi.fill(0);
      throw new Error("seed must be 32 bytes in length");
    }
    return xi;
  }
  /**
   * ML-DSA.KeyGen_internal (FIPS 204, Algorithm 6).
   *
   * @param xi A 32-octet seed.
   * @returns A keypair [publicKey, privateKey].
   */
  _keyGenInternal(xi) {
    const k = this._k;
    const l = this._l;
    const seeds = new Uint8Array(2 * SEED_SIZE2 + RHO_PRIME_SIZE);
    const s1 = newPolyVec2(l);
    const s1Hat = newPolyVec2(l);
    const s2 = newPolyVec2(k);
    const t0 = newPolyVec2(k);
    const t = new Int32Array(N2);
    try {
      this._h(seeds, xi, Uint8Array.of(k, l));
      const rho = seeds.subarray(0, SEED_SIZE2);
      const rhoPrime = seeds.subarray(SEED_SIZE2, SEED_SIZE2 + RHO_PRIME_SIZE);
      const key = seeds.subarray(SEED_SIZE2 + RHO_PRIME_SIZE);
      const a = this._expandA(rho);
      for (let i = 0; i < l; i++) {
        this._rejBoundedPoly(s1[i], rhoPrime, i);
        s1Hat[i].set(s1[i]);
        ntt2(s1Hat[i]);
      }
      for (let i = 0; i < k; i++) {
        this._rejBoundedPoly(s2[i], rhoPrime, l + i);
      }
      const pk = new Uint8Array(this._pkSize);
      const sk = new Uint8Array(this._skSize);
      pk.set(rho, 0);
      const t1 = new Int32Array(N2);
      for (let i = 0; i < k; i++) {
        matrixRowMul(t, a[i], s1Hat);
        reduce2(t);
        invNtt(t);
        for (let j = 0; j < N2; j++) {
          let v = t[j] + s2[i][j];
          v += v >> 31 & Q2;
          const hi = v + (1 << D - 1) - 1 >> D;
          t1[j] = hi;
          t0[i][j] = v - (hi << D);
        }
        simpleBitPack(pk, SEED_SIZE2 + i * T1_POLY_SIZE, t1, T1_BITS);
      }
      let off = 0;
      sk.set(rho, off);
      off += SEED_SIZE2;
      sk.set(key, off);
      off += SEED_SIZE2;
      this._h(sk.subarray(off, off + TR_SIZE), pk);
      off += TR_SIZE;
      for (let i = 0; i < l; i++) {
        bitPack(sk, off, s1[i], this._etaBits, this._eta);
        off += this._etaPolySize;
      }
      for (let i = 0; i < k; i++) {
        bitPack(sk, off, s2[i], this._etaBits, this._eta);
        off += this._etaPolySize;
      }
      for (let i = 0; i < k; i++) {
        bitPack(sk, off, t0[i], D, 1 << D - 1);
        off += T0_POLY_SIZE;
      }
      return [pk, sk];
    } finally {
      seeds.fill(0);
      t.fill(0);
      zeroPolyVec2(s1);
      zeroPolyVec2(s1Hat);
      zeroPolyVec2(s2);
      zeroPolyVec2(t0);
      this._zeroHashes();
    }
  }
  /**
   * The main part of ML-DSA.Sign_internal (FIPS 204, Algorithm 7), starting
   * from the message representative mu.
   *
   * It signs with the private key which the instance holds. The caller must
   * have validated the length of the arguments.
   * @internal
   */
  _signMu(mu, rnd) {
    const k = this._k;
    const l = this._l;
    const gamma1 = this._gamma1;
    const gamma2 = this._gamma2;
    const beta = this._beta;
    const a = __classPrivateFieldGet4(this, _MlDsaSigner_a, "f");
    const key = __classPrivateFieldGet4(this, _MlDsaSigner_key, "f");
    const s1 = __classPrivateFieldGet4(this, _MlDsaSigner_s1, "f");
    const s2 = __classPrivateFieldGet4(this, _MlDsaSigner_s2, "f");
    const t0 = __classPrivateFieldGet4(this, _MlDsaSigner_t0, "f");
    const y = newPolyVec2(l);
    const yHat = newPolyVec2(l);
    const z = newPolyVec2(l);
    const w0 = newPolyVec2(k);
    const w1 = newPolyVec2(k);
    const hints = newPolyVec2(k);
    const c = new Int32Array(N2);
    const tmp = new Int32Array(N2);
    const rhoPP = new Uint8Array(RHO_PRIME_SIZE);
    const maskBuf = new Uint8Array(this._zPolySize);
    const w1Packed = new Uint8Array(k * this._w1PolySize);
    const cTilde = new Uint8Array(this._cTildeSize);
    try {
      this._h(rhoPP, key, rnd, mu);
      for (let kappa = 0; ; kappa += l) {
        for (let i = 0; i < l; i++) {
          this._nonceBuf[0] = kappa + i & 255;
          this._nonceBuf[1] = kappa + i >> 8 & 255;
          this._h(maskBuf, rhoPP, this._nonceBuf);
          bitUnpack(y[i], maskBuf, 0, this._zBits, gamma1);
          yHat[i].set(y[i]);
          ntt2(yHat[i]);
        }
        for (let i = 0; i < k; i++) {
          matrixRowMul(tmp, a[i], yHat);
          reduce2(tmp);
          invNtt(tmp);
          for (let j = 0; j < N2; j++) {
            const w = tmp[j] + (tmp[j] >> 31 & Q2);
            const hi = highBits(w, gamma2);
            w1[i][j] = hi;
            w0[i][j] = lowBits(w, hi, gamma2);
          }
          simpleBitPack(w1Packed, i * this._w1PolySize, w1[i], this._w1Bits);
        }
        this._h(cTilde, mu, w1Packed);
        this._sampleInBall(c, cTilde);
        ntt2(c);
        let rejected = false;
        for (let i = 0; i < l && !rejected; i++) {
          pointwiseMul(tmp, c, s1[i]);
          invNtt(tmp);
          for (let j = 0; j < N2; j++)
            z[i][j] = tmp[j] + y[i][j];
          reduce2(z[i]);
          rejected = exceeds(z[i], gamma1 - beta);
        }
        if (rejected)
          continue;
        for (let i = 0; i < k && !rejected; i++) {
          pointwiseMul(tmp, c, s2[i]);
          invNtt(tmp);
          for (let j = 0; j < N2; j++)
            w0[i][j] -= tmp[j];
          reduce2(w0[i]);
          rejected = exceeds(w0[i], gamma2 - beta);
        }
        if (rejected)
          continue;
        let hintCount = 0;
        for (let i = 0; i < k && !rejected; i++) {
          pointwiseMul(tmp, c, t0[i]);
          invNtt(tmp);
          reduce2(tmp);
          rejected = exceeds(tmp, gamma2);
          if (rejected)
            break;
          for (let j = 0; j < N2; j++) {
            const hint = makeHint(w0[i][j] + tmp[j], w1[i][j], gamma2);
            hints[i][j] = hint;
            hintCount += hint;
          }
        }
        if (rejected || hintCount > this._omega)
          continue;
        const sig = new Uint8Array(this._sigSize);
        sig.set(cTilde, 0);
        let off = this._cTildeSize;
        for (let i = 0; i < l; i++) {
          bitPack(sig, off, z[i], this._zBits, gamma1);
          off += this._zPolySize;
        }
        let index = 0;
        for (let i = 0; i < k; i++) {
          for (let j = 0; j < N2; j++) {
            if (hints[i][j] !== 0)
              sig[off + index++] = j;
          }
          sig[off + this._omega + i] = index;
        }
        return sig;
      }
    } finally {
      zeroPolyVec2(y);
      zeroPolyVec2(yHat);
      zeroPolyVec2(z);
      zeroPolyVec2(w0);
      zeroPolyVec2(w1);
      c.fill(0);
      tmp.fill(0);
      rhoPP.fill(0);
      maskBuf.fill(0);
      w1Packed.fill(0);
      this._zeroHashes();
    }
  }
  // RejBoundedPoly (FIPS 204, Algorithm 31)
  _rejBoundedPoly(out, rhoPrime, nonce) {
    const buf = this._block256;
    const eta = this._eta;
    this._nonceBuf[0] = nonce & 255;
    this._nonceBuf[1] = nonce >> 8;
    this._shake256.reset();
    this._shake256.updateUnsafe(rhoPrime).updateUnsafe(this._nonceBuf);
    let ctr = 0;
    while (ctr < N2) {
      this._shake256.writeIntoUnsafe(buf);
      for (let pos = 0; pos < SHAKE256_RATE && ctr < N2; pos++) {
        let t0 = buf[pos] & 15;
        let t1 = buf[pos] >> 4;
        if (eta === 2) {
          if (t0 < 15) {
            t0 -= (205 * t0 >>> 10) * 5;
            out[ctr++] = 2 - t0;
          }
          if (t1 < 15 && ctr < N2) {
            t1 -= (205 * t1 >>> 10) * 5;
            out[ctr++] = 2 - t1;
          }
        } else {
          if (t0 < 9) {
            out[ctr++] = 4 - t0;
          }
          if (t1 < 9 && ctr < N2) {
            out[ctr++] = 4 - t1;
          }
        }
      }
    }
  }
};
_MlDsaSigner_hasKey = /* @__PURE__ */ new WeakMap(), _MlDsaSigner_a = /* @__PURE__ */ new WeakMap(), _MlDsaSigner_key = /* @__PURE__ */ new WeakMap(), _MlDsaSigner_tr = /* @__PURE__ */ new WeakMap(), _MlDsaSigner_s1 = /* @__PURE__ */ new WeakMap(), _MlDsaSigner_s2 = /* @__PURE__ */ new WeakMap(), _MlDsaSigner_t0 = /* @__PURE__ */ new WeakMap(), _MlDsaSigner_native = /* @__PURE__ */ new WeakMap(), _MlDsaSigner_nativeNoContext = /* @__PURE__ */ new WeakMap(), _MlDsaSigner_instances = /* @__PURE__ */ new WeakSet(), _MlDsaSigner_nativeFor = function _MlDsaSigner_nativeFor2(ctx) {
  if (ctx.byteLength > 0 && __classPrivateFieldGet4(this, _MlDsaSigner_nativeNoContext, "f"))
    return void 0;
  return __classPrivateFieldGet4(this, _MlDsaSigner_native, "f");
}, _MlDsaSigner_nativeSign = /** Returns undefined on failure. */
async function _MlDsaSigner_nativeSign2(native, msg, ctx) {
  try {
    return new Uint8Array(await native.subtle.sign(nativeParams(this._name, ctx), native.key, msg));
  } catch {
    if (ctx.byteLength > 0) {
      __classPrivateFieldSet4(this, _MlDsaSigner_nativeNoContext, true, "f");
    } else {
      __classPrivateFieldSet4(this, _MlDsaSigner_native, void 0, "f");
    }
    return void 0;
  }
}, _MlDsaSigner_importKey = function _MlDsaSigner_importKey2(sk) {
  const k = this._k;
  const l = this._l;
  const s1 = newPolyVec2(l);
  const s2 = newPolyVec2(k);
  const t0 = newPolyVec2(k);
  let off = 2 * SEED_SIZE2 + TR_SIZE;
  let bad = 0;
  for (let i = 0; i < l; i++) {
    bad |= bitUnpack(s1[i], sk, off, this._etaBits, this._eta);
    off += this._etaPolySize;
  }
  for (let i = 0; i < k; i++) {
    bad |= bitUnpack(s2[i], sk, off, this._etaBits, this._eta);
    off += this._etaPolySize;
  }
  if (bad !== 0) {
    zeroPolyVec2(s1);
    zeroPolyVec2(s2);
    throw new Error("invalid private key");
  }
  for (let i = 0; i < k; i++) {
    bitUnpack(t0[i], sk, off, D, 1 << D - 1);
    off += T0_POLY_SIZE;
  }
  for (let i = 0; i < l; i++)
    ntt2(s1[i]);
  for (let i = 0; i < k; i++) {
    ntt2(s2[i]);
    ntt2(t0[i]);
  }
  __classPrivateFieldSet4(this, _MlDsaSigner_a, this._expandA(sk.subarray(0, SEED_SIZE2)), "f");
  __classPrivateFieldGet4(this, _MlDsaSigner_key, "f").set(sk.subarray(SEED_SIZE2, 2 * SEED_SIZE2));
  __classPrivateFieldGet4(this, _MlDsaSigner_tr, "f").set(sk.subarray(2 * SEED_SIZE2, 2 * SEED_SIZE2 + TR_SIZE));
  __classPrivateFieldSet4(this, _MlDsaSigner_s1, s1, "f");
  __classPrivateFieldSet4(this, _MlDsaSigner_s2, s2, "f");
  __classPrivateFieldSet4(this, _MlDsaSigner_t0, t0, "f");
  __classPrivateFieldSet4(this, _MlDsaSigner_hasKey, true, "f");
};

// node_modules/@webpqc/mldsa/esm/src/mlDsaVerifier.js
var MlDsaVerifier = class _MlDsaVerifier extends MlDsaBase {
  constructor() {
    super(...arguments);
    Object.defineProperty(this, "_a", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: []
    });
    Object.defineProperty(this, "_tr", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: new Uint8Array(TR_SIZE)
    });
    Object.defineProperty(this, "_t1", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: []
    });
    Object.defineProperty(this, "_native", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: void 0
    });
    Object.defineProperty(this, "_nativeNoContext", {
      enumerable: true,
      configurable: true,
      writable: true,
      value: false
    });
  }
  /** Verifies a signature: resolves to true if the signature is valid. */
  async verify(sig, msg, opts) {
    const mu = new Uint8Array(MU_SIZE);
    try {
      assertBytes2(sig, "sig");
      assertBytes2(msg, "msg");
      const ctx = this._checkContext(opts?.context);
      if (byteLengthOf2(sig) !== this._sigSize) {
        return false;
      }
      const copy = copyBytes2(sig);
      let native;
      if (this._native !== void 0 && !(ctx.byteLength > 0 && this._nativeNoContext)) {
        msg = copyBytes2(msg);
        native = await this._nativeVerify(this._native, copy, msg, ctx);
        if (native === true)
          return true;
      }
      this._computeMu(mu, this._tr, msg, ctx);
      const result = this._verifyMu(mu, copy);
      if (native === false && result) {
        if (ctx.byteLength > 0) {
          this._nativeNoContext = true;
        } else {
          this._native = void 0;
        }
      }
      return result;
    } catch (e) {
      throw new MlDsaError(e);
    } finally {
      mu.fill(0);
      this._zeroHashes();
    }
  }
  /** Returns undefined on failure. */
  async _nativeVerify(native, sig, msg, ctx) {
    try {
      return await native.subtle.verify(nativeParams(this._name, ctx), native.key, sig, msg);
    } catch {
      if (ctx.byteLength > 0) {
        this._nativeNoContext = true;
      } else {
        this._native = void 0;
      }
      return void 0;
    }
  }
  /**
   * Creates a verifier which holds a public key.
   * @internal
   */
  static async _create(params, pk, opts) {
    const verifier = new _MlDsaVerifier(params);
    try {
      assertBytes2(pk, "pk");
      if (byteLengthOf2(pk) !== verifier._pkSize) {
        throw new Error("invalid public key");
      }
      const key = copyBytes2(pk);
      if (key.byteLength !== verifier._pkSize) {
        throw new Error("invalid public key");
      }
      const subtle = nativeSubtle2(opts?.useWebCrypto);
      verifier._importKey(key);
      const native = await importNativeKey2(subtle, "raw-public", key, params.name, "verify");
      if (subtle !== void 0 && native !== void 0) {
        verifier._native = { subtle, key: native };
      }
      return verifier;
    } catch (e) {
      throw new MlDsaError(e);
    } finally {
      verifier._zeroHashes();
    }
  }
  // pkDecode (FIPS 204, Algorithm 23). The caller must have validated the
  // length of the public key, and must call _zeroHashes() afterwards.
  _importKey(pk) {
    const k = this._k;
    const t1 = newPolyVec2(k);
    for (let i = 0; i < k; i++) {
      simpleBitUnpack(t1[i], pk, SEED_SIZE2 + i * T1_POLY_SIZE, T1_BITS);
      for (let j = 0; j < N2; j++)
        t1[i][j] <<= D;
      ntt2(t1[i]);
    }
    this._a = this._expandA(pk.subarray(0, SEED_SIZE2));
    this._h(this._tr, pk);
    this._t1 = t1;
  }
  /**
   * The main part of ML-DSA.Verify_internal (FIPS 204, Algorithm 8), starting
   * from the message representative mu.
   *
   * It verifies with the public key which the instance holds. The caller
   * must have validated the type of the arguments, and must call
   * _zeroHashes() afterwards.
   * @internal
   */
  _verifyMu(mu, sig) {
    if (byteLengthOf2(sig) !== this._sigSize) {
      return false;
    }
    const k = this._k;
    const l = this._l;
    const gamma1 = this._gamma1;
    const gamma2 = this._gamma2;
    const omega = this._omega;
    const cTilde = sig.subarray(0, this._cTildeSize);
    const z = newPolyVec2(l);
    let off = this._cTildeSize;
    for (let i = 0; i < l; i++) {
      bitUnpack(z[i], sig, off, this._zBits, gamma1);
      if (exceeds(z[i], gamma1 - this._beta)) {
        return false;
      }
      off += this._zPolySize;
    }
    const hints = newPolyVec2(k);
    let index = 0;
    for (let i = 0; i < k; i++) {
      const end = sig[off + omega + i];
      if (end < index || end > omega) {
        return false;
      }
      const first = index;
      for (; index < end; index++) {
        if (index > first && sig[off + index - 1] >= sig[off + index]) {
          return false;
        }
        hints[i][sig[off + index]] = 1;
      }
    }
    for (; index < omega; index++) {
      if (sig[off + index] !== 0) {
        return false;
      }
    }
    const a = this._a;
    const t1 = this._t1;
    const c = new Int32Array(N2);
    this._sampleInBall(c, cTilde);
    ntt2(c);
    for (let i = 0; i < l; i++)
      ntt2(z[i]);
    const w = new Int32Array(N2);
    const w1Packed = new Uint8Array(k * this._w1PolySize);
    for (let i = 0; i < k; i++) {
      matrixRowMul(w, a[i], z);
      for (let j = 0; j < N2; j++)
        w[j] -= montgomeryMul(c[j], t1[i][j]);
      reduce2(w);
      invNtt(w);
      for (let j = 0; j < N2; j++) {
        w[j] = useHint(w[j] + (w[j] >> 31 & Q2), hints[i][j], gamma2);
      }
      simpleBitPack(w1Packed, i * this._w1PolySize, w, this._w1Bits);
    }
    const cTilde2 = new Uint8Array(this._cTildeSize);
    this._h(cTilde2, mu, w1Packed);
    let diff = 0;
    for (let i = 0; i < cTilde.length; i++) {
      diff |= cTilde[i] ^ cTilde2[i];
    }
    return diff === 0;
  }
};

// node_modules/@webpqc/mldsa/esm/src/params.js
var ML_DSA_65 = {
  name: "ML-DSA-65",
  k: 6,
  l: 5,
  eta: 4,
  tau: 49,
  gamma1Bits: 19,
  gamma2: 261888,
  // (Q - 1) / 32
  omega: 55,
  cTildeSize: 48
};
var ML_DSA_87 = {
  name: "ML-DSA-87",
  k: 8,
  l: 7,
  eta: 2,
  tau: 60,
  gamma1Bits: 19,
  gamma2: 261888,
  // (Q - 1) / 32
  omega: 75,
  cTildeSize: 64
};

// node_modules/@webpqc/mldsa/esm/src/mlDsa65.js
function generateMlDsa65KeyPair() {
  return MlDsaSigner._generateKeyPair(ML_DSA_65);
}
function createMlDsa65Signer(sk, opts) {
  return MlDsaSigner._create(ML_DSA_65, sk, opts);
}
function createMlDsa65Verifier(pk, opts) {
  return MlDsaVerifier._create(ML_DSA_65, pk, opts);
}

// node_modules/@webpqc/mldsa/esm/src/mlDsa87.js
function generateMlDsa87KeyPair() {
  return MlDsaSigner._generateKeyPair(ML_DSA_87);
}
function createMlDsa87Signer(sk, opts) {
  return MlDsaSigner._create(ML_DSA_87, sk, opts);
}
function createMlDsa87Verifier(pk, opts) {
  return MlDsaVerifier._create(ML_DSA_87, pk, opts);
}
export {
  createMlDsa65Signer,
  createMlDsa65Verifier,
  createMlDsa87Signer,
  createMlDsa87Verifier,
  createMlKem1024Decapsulator,
  createMlKem1024Encapsulator,
  createMlKem768Decapsulator,
  createMlKem768Encapsulator,
  generateMlDsa65KeyPair,
  generateMlDsa87KeyPair,
  generateMlKem1024KeyPair,
  generateMlKem768KeyPair
};
/*! Bundled license information:

mlkem/esm/src/sha3/utils.js:
  (*! noble-hashes - MIT License (c) 2022 Paul Miller (paulmillr.com) *)
*/
