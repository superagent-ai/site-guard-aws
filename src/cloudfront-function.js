// CloudFront Function (runtime: cloudfront-js-2.0, event: viewer-request)
// Routes ONLY AWS WAF-tagged Site Guard decoy/lure requests to the Decoy Lambda
// Function URL via cf.updateRequestOrigin(). Normal traffic returns immediately.
import cf from 'cloudfront';

var MARKER = '__DECOY_MARKER_SECRET__';
var DECOY_ORIGIN = '__DECOY_LAMBDA_URL_HOST__';

function handler(event) {
  var req = event.request;
  var tag = req.headers['x-amzn-waf-sa-decoy'];
  if (!tag || tag.value !== MARKER) {
    return req;
  }

  var origUri = req.uri || '/';
  // Prefix URI with per-request nonce so CloudFront never serves or stores cached
  // decoy responses, even when the behavior uses CachingOptimized (MinTTL >= 1s).
  req.uri = '/__sa_decoy/' + event.context.requestId + origUri;

  var customHeaders = {
    'x-sa-orig-uri': origUri,
    'x-sa-client-ip': event.viewer && event.viewer.ip ? event.viewer.ip : '',
    'x-sa-marker': MARKER
  };

  var count = 3;
  function addHeader(name, val) {
    if (val && count < 10) {
      customHeaders[name] = val;
      count++;
    }
  }
  addHeader('x-sa-orig-host', req.headers.host && req.headers.host.value);
  if (req.method === 'POST') {
    addHeader('x-sa-content-type', req.headers['content-type'] && req.headers['content-type'].value);
    addHeader('x-sa-origin', req.headers.origin && req.headers.origin.value);
    addHeader('x-sa-sec-fetch-site', req.headers['sec-fetch-site'] && req.headers['sec-fetch-site'].value);
  }
  addHeader('x-sa-auth', req.headers.authorization && req.headers.authorization.value);
  addHeader('x-sa-scanner', req.headers['x-superagent-scanner'] && req.headers['x-superagent-scanner'].value);
  addHeader('x-sa-trip', req.cookies && req.cookies.sa_trip && req.cookies.sa_trip.value);
  addHeader('x-sa-user-agent', req.headers['user-agent'] && req.headers['user-agent'].value);

  cf.updateRequestOrigin({
    domainName: DECOY_ORIGIN,
    customHeaders: customHeaders,
    customOriginConfig: {
      port: 443,
      protocol: 'https',
      sslProtocols: ['TLSv1.2']
    }
  });

  return req;
}
