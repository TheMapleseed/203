'use strict';

const assert = require('assert');
const crypto = require('crypto');
const {
  mlkem768KeygenSync,
  mlkem768EncapsSync,
  mlkem768DecapsSync,
  getSizes,
  tunnelFrameSealSync,
  tunnelFrameOpenSync,
  tunnelSessionPackSync,
  tunnelSessionUnpackSync,
  getTunnelFrameSizes,
} = require('..');

const sizes = getSizes();
assert.strictEqual(sizes.MLKEM768_EK_SIZE, 1184);
assert.strictEqual(sizes.MLKEM768_DK_SIZE, 2400);
assert.strictEqual(sizes.MLKEM768_CT_SIZE, 1088);
assert.strictEqual(sizes.MLKEM768_SS_SIZE, 32);
assert.strictEqual(sizes.MLKEM_SEED_SIZE, 32);

const seed = crypto.randomBytes(32);
const { ek, dk } = mlkem768KeygenSync(seed);
assert.strictEqual(ek.length, 1184);
assert.strictEqual(dk.length, 2400);

const m = crypto.randomBytes(32);
const { ct, ss: ss1 } = mlkem768EncapsSync(ek, m);
assert.strictEqual(ct.length, 1088);
assert.strictEqual(ss1.length, 32);

const ss2 = mlkem768DecapsSync(ct, dk);
assert.deepStrictEqual(ss2, ss1);

const tf = getTunnelFrameSizes();
assert.strictEqual(tf.SESSION_STATE_BYTES, 200);
assert.strictEqual(tf.SESSION_PACKED_BYTES, 216);
assert.strictEqual(tf.MAX_MSG, 4096);
assert.strictEqual(tf.MAX_WIRE, 32 + 4096);
assert.strictEqual(tf.TAG, 16);
assert.strictEqual(tf.SESSION_PACK_HEADER_U32_BE_0, 0x46323033);
assert.strictEqual(tf.SESSION_PACK_HEADER_U32_BE_1, 0x53310001);

/* Symmetric session (tx keys == rx keys) for loopback frame test — not a real tunnel role. */
const st = Buffer.alloc(tf.SESSION_STATE_BYTES, 0);
st.fill(0x42, 0, 32);
st.fill(0x43, 32, 64);
st.copy(st, 64, 0, 32);
st.copy(st, 96, 32, 64); /* txm -> rxm; Buffer.copy(target, tgtStart, srcStart, srcEnd) */
st.fill(0x44, 128, 140);
st.copy(st, 140, 128, 140); /* txb (12 B) -> rxb; (target, tgtStart, srcStart, srcEnd exclusive) */

const plain = Buffer.from([0, 1, 2, 255, 0xfe, 0x00, 0x0a]);
const wire1 = tunnelFrameSealSync(st, plain);
assert.ok(wire1.length <= tf.MAX_WIRE);
const opened1 = tunnelFrameOpenSync(st, wire1);
assert.deepStrictEqual(opened1, plain);
const wire2 = tunnelFrameSealSync(st, Buffer.from('second'));
const opened2 = tunnelFrameOpenSync(st, wire2);
assert.deepStrictEqual(opened2, Buffer.from('second'));

const packed = tunnelSessionPackSync(st);
assert.strictEqual(packed.length, tf.SESSION_PACKED_BYTES);
const stRound = tunnelSessionUnpackSync(packed);
assert.strictEqual(stRound.length, tf.SESSION_STATE_BYTES);
assert.deepStrictEqual(stRound, st, 'pack/unpack must restore session bytes');

console.log('fips203-tunnel-native: ML-KEM-768 + tunnel frame roundtrip OK');
