// Composable Site Guard viewer-response helper for existing CloudFront Functions
// (runtime: cloudfront-js-2.0). Prepend this block above your existing handler
// and return saSiteGuardResponse(event) at the end of handler(event):
//
//   return saSiteGuardResponse(event);
//
function saSiteGuardResponse(event) {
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
