// Safe file (737 negative control): this file compares secrets with an
// equality operator in one place, but it also calls a constant-time
// comparison, so the whole file is exempt — a file using the
// constant-time call passes clean. None of this is real code — it
// exists only so the scanner has something to NOT flag.
const crypto = require('node:crypto');

function tokensMatch(storedToken, suppliedToken) {
  if (storedToken.length !== suppliedToken.length) return false;
  return crypto.timingSafeEqual(Buffer.from(storedToken), Buffer.from(suppliedToken));
}

module.exports = { tokensMatch };
