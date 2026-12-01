// Dirty fixture: every injection pattern + two generic-secret assignments.
// None of this is real code — it exists only so the scanner has something
// to flag. All "secrets" here are fake random strings, never real credentials.
const apiKey = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2';
const dbPassword = 'SuperSecret123!@#4567890abcdef';
const userInput = 'PLACEHOLDER-INPUT';
const userId = '42';
const name = 'test';
const element = { innerHTML: '' };
const { exec } = require('node:child_process');
const db = { query: () => {} };

eval(userInput);
const fn = new Function('return ' + userInput);
exec(`ls ${userInput}`);
exec('ls ' + userInput);
db.query(`SELECT * FROM users WHERE name = '${name}'`);
db.query('SELECT * FROM users WHERE id = ' + userId);
element.innerHTML = userInput;
document.write(userInput);
const markup = { __html: userInput };
const jsx = `<div dangerouslySetInnerHTML={markup}></div>`;

// ReDoS plants (743): one per heuristic — nested quantifier, overlapping
// greedy matches, overlapping alternation, and a RegExp-string argument.
const nestedQuantifier = /(a+)+$/;
const overlappingDotStar = /(.*.*)test/;
const overlappingAlternation = /(ab|a)+$/;
const fromString = new RegExp('(x+)+');

// Weak-randomness plants (736): the weak-RNG call feeding a security
// value — assigned to a token, a session id, a password, passed as an
// argument to a security-named function, and as an object property.
const token = Math.random().toString(36).slice(2);
const sessionId = 'sess-' + Math.random();
const resetPassword = Math.random().toString(36);
const code = generateOtp(Math.random());
const creds = { password: Math.random().toString(36) };

// Near-misses (736): ordinary uses of the weak-RNG call — jitter,
// dice, sampling. No security context on the line, so these must not flag.
const jitter = Math.random() * 1000;
function rollDice() {
  return Math.floor(Math.random() * 6) + 1;
}
const sample = Math.random();

module.exports = { fn, jsx };
