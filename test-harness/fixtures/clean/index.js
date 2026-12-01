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

// JWT safe use (740 negative control): verify pins an algorithms
// allowlist (so no confusion flag), and decode sits beside a real
// verify (so the decode-without-verify flag does not fire).
const jwt = require('jsonwebtoken');
function verifyToken(token, publicKey) {
  return jwt.verify(token, publicKey, { algorithms: ['RS256'] });
}
function peekToken(token) {
  return jwt.decode(token);
}

// Template-injection negative control (744): a render call with a
// static template name and user input only in the data object, and
// a template literal interpolating a non-user-input variable, must
// not flag — only the template argument itself is judged.
const ejs = require('ejs');
function renderProfile(req, res) {
  return ejs.render('profile', { name: req.body.name });
}
function renderGreeting(user) {
  return ejs.render(`Hello ${user.name}`, {});
}

// XXE negative control (739): a parser with entities explicitly
// disabled, and a parse with safe options only, must not flag.
const libxmljs = require('libxmljs');
const xmlDoc = libxmljs.parseXmlString(xml, { noent: false });
const safeXml = libxmljs.parseXml(xml, { trim: true });

// Trust-proxy negative control (741): a scoped hop count must not
// flag — only the blanket value is a review flag.
const proxyApp = { set: function () {} };
proxyApp.set('trust proxy', 1);

// Unicode-identity negative control (742): normalizing before
// comparing must not flag — the narrow rule only fires when the
// file has no normalize call.
function safeEmailsMatch(a, b) {
  return a.normalize('NFC') === b.normalize('NFC');
}

module.exports = { add, greeting, passwordsMatch, merged, grid, verifyToken, peekToken, renderProfile, renderGreeting, xmlDoc, safeXml, proxyApp, safeEmailsMatch };
