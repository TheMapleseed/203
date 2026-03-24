'use strict';

const path = require('path');
const binding = require('node-gyp-build')(path.join(__dirname, '..'));

/**
 * @param {Buffer} seed 32-byte cryptographic seed
 * @returns {{ ek: Buffer, dk: Buffer }}
 */
function mlkem768KeygenSync(seed) {
  if (!Buffer.isBuffer(seed) || seed.length !== 32) {
    throw new TypeError('seed must be a Buffer of length 32');
  }
  return binding.mlkem768KeygenSync(seed);
}

/**
 * @param {Buffer} ek 1184-byte encapsulation key
 * @param {Buffer} m 32-byte encapsulation coins
 * @returns {{ ct: Buffer, ss: Buffer }}
 */
function mlkem768EncapsSync(ek, m) {
  if (!Buffer.isBuffer(ek) || !Buffer.isBuffer(m)) {
    throw new TypeError('ek and m must be Buffers');
  }
  return binding.mlkem768EncapsSync(ek, m);
}

/**
 * @param {Buffer} ct 1088-byte ciphertext
 * @param {Buffer} dk 2400-byte decapsulation key
 * @returns {Buffer} 32-byte shared secret
 */
function mlkem768DecapsSync(ct, dk) {
  if (!Buffer.isBuffer(ct) || !Buffer.isBuffer(dk)) {
    throw new TypeError('ct and dk must be Buffers');
  }
  return binding.mlkem768DecapsSync(ct, dk);
}

function getSizes() {
  return binding.getSizes();
}

/**
 * @param {Buffer} sessionState 200-byte mutable session
 * @param {Buffer} asciiLine 7-bit ASCII line (same bytes as fips203_tunnel stdin line; spacing preserved)
 * @returns {Buffer} wire frame bytes
 */
function tunnelSendAsciiLineSync(sessionState, asciiLine) {
  if (!Buffer.isBuffer(sessionState) || !Buffer.isBuffer(asciiLine)) {
    throw new TypeError('sessionState and asciiLine must be Buffers');
  }
  return binding.tunnelSendAsciiLineSync(sessionState, asciiLine);
}

/**
 * @param {Buffer} sessionState 200-byte mutable session
 * @param {Buffer} wire full frame from the tunnel byte stream
 * @returns {Buffer} same ASCII bytes as sent (one MsgPack string per frame)
 */
function tunnelRecvAsciiLineSync(sessionState, wire) {
  if (!Buffer.isBuffer(sessionState) || !Buffer.isBuffer(wire)) {
    throw new TypeError('sessionState and wire must be Buffers');
  }
  return binding.tunnelRecvAsciiLineSync(sessionState, wire);
}

/** @param {Buffer} sessionState 200 bytes */
function tunnelSessionPackSync(sessionState) {
  if (!Buffer.isBuffer(sessionState)) throw new TypeError('sessionState must be a Buffer');
  return binding.tunnelSessionPackSync(sessionState);
}

/** @param {Buffer} packed 216 bytes (portable big-endian blob) */
function tunnelSessionUnpackSync(packed) {
  if (!Buffer.isBuffer(packed)) throw new TypeError('packed must be a Buffer');
  return binding.tunnelSessionUnpackSync(packed);
}

function getTunnelFrameSizes() {
  return binding.getTunnelFrameSizes();
}

module.exports = {
  mlkem768KeygenSync,
  mlkem768EncapsSync,
  mlkem768DecapsSync,
  getSizes,
  tunnelSendAsciiLineSync,
  tunnelRecvAsciiLineSync,
  tunnelSessionPackSync,
  tunnelSessionUnpackSync,
  getTunnelFrameSizes,
};
