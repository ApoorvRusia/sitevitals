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

// Timing-unsafe comparison plants (737): a secret value compared
// with an equality operator when the file has no constant-time
// comparison call — one per operator.
const isMatch = password === storedPassword;
const looseMatch = password == inputPassword;
const hashDiffers = storedHash != computedHash;
const tokenDiffers = apiToken !== userToken;

// Near-misses (737): comparisons that must not flag — against a
// literal, a length against a number, and a non-secret variable.
if (token === undefined) { requestLogin(); }
const lengthOk = password.length === 8;
if (username === 'admin') { showAdmin(); }

// Prototype-pollution plants (738): one per sink — a dangerous-key
// assignment (dot and bracket forms), a deep merge of user input, an
// assign of user input, and a two-level dynamic-key assignment.
user.__proto__ = polluted;
settings['constructor'] = injected;
_.merge({}, req.body);
Object.assign(target, req.body);
userConfig[key][subKey] = value;

// Near-misses (738): reads and trusted-data uses that must not flag
// — a prototype read, a merge/assign of literals, numeric bracket
// keys, and a prototype method definition.
const proto = obj.__proto__;
_.merge({}, defaults);
Object.assign({}, { theme: 'dark' });
matrix[0][1] = 0;
Foo.prototype.bar = function () {};

// JWT algorithm-confusion plants (740): one per shape — an
// algorithm option set to none (singular and list forms), a verify
// with no allowlist (no options, and options without the allowlist
// key), and a public key as the secret with an HS algorithm or no
// pin at all.
jwt.sign(payload, secret, { algorithm: 'none' });
jwt.verify(token, secret, { algorithms: ['none'] });
jwt.verify(token, secret);
jwt.verify(token, secret, { expiresIn: '1h' });
jwt.verify(token, publicKey, { algorithms: ['HS256'] });
jwt.verify(token, publicKey);

// Near-misses (740): safe JWT uses that must not flag — a verify
// with an algorithms allowlist, a public key with an asymmetric-only
// allowlist, an HS algorithm with a proper shared secret, and a
// decode beside a real verify (this file verifies, so decode is
// exempt here).
jwt.verify(token, secret, { algorithms: ['RS256'] });
jwt.verify(token, publicKey, { algorithms: ['RS256'] });
jwt.sign(payload, secret, { algorithm: 'HS256' });
const peeked = jwt.decode(token);

// Template-injection plants (744): one per sink shape — a template
// literal interpolating user input passed to a render/compile call
// (one per engine), and a template string built by concatenating
// user input.
ejs.render(`Hello ${req.body.name}`, {});
Handlebars.compile(`Welcome ${req.query.user}`);
nunjucks.renderString(`Hi ${req.params.name}`, {});
pug.compile(`p Hello ${userInput}`);
_.template(`Hello ${req.body.name}`);
res.render(`Hello ${req.body.name}`, {});
ejs.render('Hello ' + req.body.name, {});

// Near-misses (744): renders that must not flag — a static template
// name with user input only in the data object, a template literal
// with no interpolation, an interpolation of a non-user-input
// variable, a template literal with user input but no render call,
// and a compile of a template literal with a plain variable.
res.render('profile', { name: req.body.name });
ejs.render(`Hello world`, {});
ejs.render(`Hello ${user.name}`, {});
const html = `Hello ${req.body.name}`;
handlebars.compile(`Hello ${name}`);

// XXE-config plants (739): one per shape — libxmljs with entity
// substitution / DTD loading enabled, and a generic parser built
// with entity resolution enabled.
libxmljs.parseXmlString(xml, { noent: true });
libxmljs.parseXml(xml, { dtdload: true });
libxmljs.parseXmlString(xml, { dtdvalid: true });
const doc = libxmljs.parseXml(xml, { noent: true, dtdload: true });
libxmljs.parseXml(xml, { dtdattr: true });
const parser = new XMLParser({ resolveEntities: true });

// Near-misses (739): parsers that must not flag — entities
// explicitly disabled, a safe default with no options, safe options
// only, internal-entity processing only, and network fetching
// disabled (a mitigation, not an enabling option).
libxmljs.parseXmlString(xml, { noent: false });
libxmljs.parseXml(xml);
libxmljs.parseXmlString(xml, { trim: true });
const safeParser = new XMLParser({ processEntities: true });
const netOff = libxmljs.parseXml(xml, { nonet: true });

// Trust-proxy plants (741): blanket trust in each shape — the
// Express setter (single and double quotes), the Express enable
// call, an options object with the blanket value, and the setter
// on a differently-named app.
app.set('trust proxy', true);
app.set("trust proxy", true);
app.enable('trust proxy');
const server = fastify({ trustProxy: true });
api.set('trust proxy', true);

// Near-misses (741): scoped settings that must not flag — a hop
// count, a named value, an explicit subnet list, the setting
// disabled, and a hop count in the options-object form.
app.set('trust proxy', 1);
app.set('trust proxy', 'loopback');
app.set('trust proxy', ['10.0.0.0/8', '172.16.0.0/12']);
app.set('trust proxy', false);
const scoped = fastify({ trustProxy: ['10.0.0.0/8'] });

// Unicode-identity plants (742): identity comparisons on email /
// username identifiers in a file with no normalize call — the narrow
// rule (identity comparisons only, only when the file has no
// normalize call) must flag each one.
if (email === storedEmail) { return true; }
if (username == inputUsername) { return true; }
if (user.email !== account.email) { return true; }
if (userEmail != expectedEmail) { return true; }
if (req.body.username === dbUsername) { return true; }

// Near-misses (742): comparisons that must not flag — a number, a
// literal-to-literal comparison, an identity value against a literal,
// a length against a number, and an identity value against an empty
// string literal.
if (count === 5) { return true; }
if ('a' === 'b') { return true; }
if (email === 'admin@example.com') { return true; }
const nameLengthOk = password.length === 8;
if (username !== '') { return true; }

module.exports = { fn, jsx };
