// JWT decode without verify (740 plant): this file decodes a token
// and never verifies one, so the decoded payload is trusted
// unchecked. A separate file is needed because the decode flag only
// fires when its own file has no verify call.
const jwt = require('jsonwebtoken');

function readToken(token) {
  return jwt.decode(token);
}

module.exports = { readToken };
