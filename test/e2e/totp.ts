// RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 s steps) with node:crypto only, for the
// authenticator-app steps of the e2e suite.
import { createHmac } from 'node:crypto';

const PERIOD = 30;
const DIGITS = 6;

/** base32Decode reads an RFC 4648 base32 secret; padding, spaces and case are ignored. */
export function base32Decode(s: string): Buffer {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = s.toUpperCase().replace(/[\s=]/g, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const i = alphabet.indexOf(ch);
    if (i < 0) throw new Error('setup key is not base32');
    value = (value << 5) | i;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >>> bits) & 0xff);
    }
  }
  return Buffer.from(out);
}

/** step is the RFC 6238 time step of a unix time in milliseconds. */
export const step = (ms: number = Date.now()): number => Math.floor(ms / 1000 / PERIOD);

/** hotp is the RFC 4226 code of key at counter. */
export function hotp(key: Buffer, counter: number): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const mac = createHmac('sha1', key).update(msg).digest();
  const off = mac[mac.length - 1] & 0x0f;
  const bin = (mac.readUInt32BE(off) & 0x7fffffff) % 10 ** DIGITS;
  return String(bin).padStart(DIGITS, '0');
}

/** totp is the code of a base32 secret at time step s. */
export const totp = (secret: string, s: number = step()): string => hotp(base32Decode(secret), s);
