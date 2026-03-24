/// <reference types="node" />

export interface Mlkem768Keypair {
  ek: Buffer;
  dk: Buffer;
}

export interface Mlkem768Encaps {
  ct: Buffer;
  ss: Buffer;
}

export interface MlkemSizes {
  MLKEM768_EK_SIZE: number;
  MLKEM768_DK_SIZE: number;
  MLKEM768_CT_SIZE: number;
  MLKEM768_SS_SIZE: number;
  MLKEM_SEED_SIZE: number;
}

/** Constants for FIPS203TUNNEL-GCM frames + session state buffers */
export interface TunnelFrameSizes {
  SESSION_STATE_BYTES: number;
  SESSION_PACKED_BYTES: number;
  /** First 8 bytes of packed blob = big-endian u64; these are the high/low u32 parts (JS safe integers). */
  SESSION_PACK_HEADER_U32_BE_0: number;
  SESSION_PACK_HEADER_U32_BE_1: number;
  MAX_MSG: number;
  MAX_WIRE: number;
  TAG: number;
}

export function mlkem768KeygenSync(seed: Buffer): Mlkem768Keypair;
export function mlkem768EncapsSync(ek: Buffer, m: Buffer): Mlkem768Encaps;
export function mlkem768DecapsSync(ct: Buffer, dk: Buffer): Buffer;
export function getSizes(): MlkemSizes;

/** Tunnel data: one MessagePack string per frame (7-bit ASCII line); spacing preserved. */
export function tunnelSendAsciiLineSync(sessionState: Buffer, asciiLine: Buffer): Buffer;
export function tunnelRecvAsciiLineSync(sessionState: Buffer, wire: Buffer): Buffer;
export function tunnelSessionPackSync(sessionState: Buffer): Buffer;
export function tunnelSessionUnpackSync(packed: Buffer): Buffer;
export function getTunnelFrameSizes(): TunnelFrameSizes;
