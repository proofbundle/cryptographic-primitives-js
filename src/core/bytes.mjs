// SPDX-License-Identifier: AGPL-3.0-or-later
// Byte helpers shared by the primitive modules and the verifier.

export function fromHex(hex) {
  if (hex == null) return new Uint8Array(0);
  if (typeof hex !== 'string') throw new TypeError('hex must be a string');
  if (hex.length % 2) throw new Error('hex: odd length');
  if (!/^[0-9a-fA-F]*$/.test(hex)) throw new Error('hex: non-hex character');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(2 * i, 2), 16);
  return out;
}

export function toHex(bytes) {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

/** Materialise a vector input spec: {message_hex} | {repeat:{byte,count}}. */
export function messageOf(input = {}) {
  if (input.message_hex != null) return fromHex(input.message_hex);
  if (input.repeat) {
    const { byte, count } = input.repeat;
    const out = new Uint8Array(count);
    out.fill(byte);
    return out;
  }
  if (input.utf8 != null) return new TextEncoder().encode(input.utf8);
  if (input.ascii != null) return new TextEncoder().encode(input.ascii);
  return new Uint8Array(0);
}
