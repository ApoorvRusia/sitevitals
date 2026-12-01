// Clean fixture: ordinary code with no secrets, no vulnerable deps,
// no injection patterns. If the scanner flags anything here, the scanner
// is wrong — not the fixture.
function add(a, b) {
  return a + b;
}

const greeting = 'hello, world';

// Benign weak-RNG use (736 negative control): a dice roll with no
// security context on the line must not flag.
const roll = Math.floor(Math.random() * 6) + 1;

// Timing-safe comparison (737 negative control): this file uses a
// constant-time comparison, so the length check on secrets below is
// exempt — a file that calls the constant-time call passes clean.
const crypto = require('node:crypto');
function passwordsMatch(storedPassword, suppliedPassword) {
  if (storedPassword.length !== suppliedPassword.length) return false;
  return crypto.timingSafeEqual(Buffer.from(storedPassword), Buffer.from(suppliedPassword));
}

// Prototype-pollution negative control (738): a merge/assign of
// trusted literals and numeric bracket keys must not flag.
const merged = Object.assign({}, { theme: 'dark' });
const grid = [];
grid[0][1] = 0;

module.exports = { add, greeting, passwordsMatch, merged, grid };
