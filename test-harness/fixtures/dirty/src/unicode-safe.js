// Unicode-safe: normalizes before comparing, so the narrow rule
// (identity comparisons only when no normalize call in the file)
// must not flag anything here — the file-level exemption.
function emailsMatch(a, b) {
  return a.normalize('NFC') === b.normalize('NFC');
}
function usernamesMatch(a, b) {
  const left = a.normalize();
  const right = b.normalize();
  return left === right;
}

module.exports = { emailsMatch, usernamesMatch };
