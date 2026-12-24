// @ts-check
// Password hashing: scrypt from node:crypto, with the cost stored beside each hash
// so it can be raised later without invalidating accounts.
import { randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";

const derive = /** @type {(p: string, s: Buffer, n: number, o: object) => Promise<Buffer>} */ (promisify(scrypt));
const COST = { N: 2 ** 16, r: 8, p: 1 };
const MAXMEM = 256 * 1024 * 1024;
export const MIN_PASSWORD_LENGTH = 10;

/** @param {string} password */
export async function hashPassword(password) {
  const salt = randomBytes(16);
  const key = await derive(password.normalize("NFKC"), salt, 32, { ...COST, maxmem: MAXMEM });
  return ["scrypt", COST.N, COST.r, COST.p, salt.toString("base64"), key.toString("base64")].join("$");
}

/** @type {Promise<string> | undefined} */
let decoy;

/**
 * Check a password. With no stored hash (unknown account) the same work is done
 * against a decoy, so response time does not reveal which emails exist.
 * @param {string} password
 * @param {string | undefined} stored
 */
export async function verifyPassword(password, stored) {
  decoy ??= hashPassword(randomBytes(16).toString("hex"));
  const [scheme, N, r, p, salt, key] = (stored ?? (await decoy)).split("$");
  if (scheme !== "scrypt") return false;
  const want = Buffer.from(key, "base64");
  const got = await derive(password.normalize("NFKC"), Buffer.from(salt, "base64"), want.length, {
    N: Number(N), r: Number(r), p: Number(p), maxmem: MAXMEM,
  });
  return timingSafeEqual(got, want) && stored !== undefined;
}

/** @param {string} password @returns {string | null} a reason to refuse it */
export function passwordProblem(password) {
  if (password.length < MIN_PASSWORD_LENGTH) return `Use at least ${MIN_PASSWORD_LENGTH} characters.`;
  if (password.length > 200) return "Use at most 200 characters.";
  return null;
}
