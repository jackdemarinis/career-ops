// @ts-check
// Failed sign-in limits, counted per address and per account. The account limit is
// what holds when an attacker spreads guesses across many addresses.
export class Throttle {
  constructor({ limit = 10, windowMs = 15 * 60_000, now = Date.now } = {}) {
    this.limit = limit;
    this.windowMs = windowMs;
    this.now = now;
    /** @type {Map<string, { count: number, resetAt: number }>} */
    this.entries = new Map();
  }

  /** @param {string[]} keys */
  blocked(keys) {
    return keys.some((key) => {
      const e = this.entries.get(key);
      return e !== undefined && e.resetAt > this.now() && e.count >= this.limit;
    });
  }

  /** Counted before the password check, so parallel guesses cannot all slip under the limit. @param {string[]} keys */
  hit(keys) {
    const now = this.now();
    if (this.entries.size > 10_000) {
      for (const [key, e] of this.entries) if (e.resetAt <= now) this.entries.delete(key);
    }
    for (const key of keys) {
      const e = this.entries.get(key);
      if (e && e.resetAt > now) e.count += 1;
      else this.entries.set(key, { count: 1, resetAt: now + this.windowMs });
    }
  }

  /** @param {string[]} keys */
  clear(keys) { for (const key of keys) this.entries.delete(key); }
}
