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

module.exports = { add, greeting };
