// CloudFront Function (runtime: cloudfront-js-2.0, event: viewer-response)
// Restores Set-Cookie: sa_trip on Site Guard decoy responses when the
// distribution's Cache Policy / Origin Request Policy does not forward cookies
// (e.g. CachingOptimized or CachingDisabled without an Origin Request Policy).
// Normal traffic has no x-sa-set-cookie header and returns immediately.
function handler(event) {
  var res = event.response;
  var sc = res.headers['x-sa-set-cookie'];
  if (!sc || !sc.value) {
    return res;
  }

  var raw = sc.value;
  delete res.headers['x-sa-set-cookie'];

  var semi = raw.indexOf(';');
  var pair = semi === -1 ? raw : raw.slice(0, semi);
  var eq = pair.indexOf('=');
  if (eq > 0) {
    var name = pair.slice(0, eq).trim();
    var value = pair.slice(eq + 1).trim();
    var attributes = semi === -1 ? '' : raw.slice(semi + 1).trim();
    if (!res.cookies) {
      res.cookies = {};
    }
    res.cookies[name] = attributes
      ? { value: value, attributes: attributes }
      : { value: value };
  }

  return res;
}
