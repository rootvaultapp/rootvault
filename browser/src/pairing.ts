// Pairing values. Only erasable TypeScript here: the unit test runs this file in Node.

import { PALETTE } from "./palette.ts";

export function randomHex(bytes: number): string {
  const b = new Uint8Array(bytes);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** The code both the extension and the app show while pairing: the 3×3 emoji grid and
 * 15 letters of device pairing (core `browser::pairing_code`, `pairing::Code::from_hash`). */
export interface PairingCode {
  emojis: string[];
  /** `ABCDE-FGHIJ-KLMNO` */
  letters: string;
}

function bigFrom(bytes: Uint8Array): bigint {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}

export async function pairingCode(keyHex: string): Promise<PairingCode> {
  const label = new TextEncoder().encode("rootvault browser pairing code\0");
  const key = fromHex(keyHex);
  const data = new Uint8Array(label.length + key.length);
  data.set(label);
  data.set(key, label.length);
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  let hi = bigFrom(d.subarray(0, 16)) % 200n ** 9n;
  let lo = bigFrom(d.subarray(16)) % 26n ** 15n;
  const emojis: string[] = new Array(9);
  for (let i = 8; i >= 0; i--) {
    emojis[i] = PALETTE[Number(hi % 200n)];
    hi /= 200n;
  }
  const letters: string[] = new Array(15);
  for (let i = 14; i >= 0; i--) {
    letters[i] = String.fromCharCode(65 + Number(lo % 26n));
    lo /= 26n;
  }
  const l = letters.join("");
  return { emojis, letters: `${l.slice(0, 5)}-${l.slice(5, 10)}-${l.slice(10)}` };
}

/** A name for this browser that the app shows ("Firefox", "Chromium", ...). */
export function browserName(userAgent: string): string {
  const known: [RegExp, string][] = [
    [/Edg\//, "Microsoft Edge"],
    [/Vivaldi\//, "Vivaldi"],
    [/Thorium\//, "Thorium"],
    [/Firefox\//, "Firefox"],
    [/Chrome\//, "Chromium"],
  ];
  return known.find(([re]) => re.test(userAgent))?.[1] ?? "Browser";
}
