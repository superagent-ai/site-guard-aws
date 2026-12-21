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

  if (req.headers.host && req.headers.host.value) {
    customHeaders['x-sa-orig-host'] = req.headers.host.value;
  }
  if (req.headers['user-agent'] && req.headers['user-agent'].value) {
    customHeaders['x-sa-user-agent'] = req.headers['user-agent'].value;
  }
  if (req.headers.authorization && req.headers.authorization.value) {
    customHeaders['x-sa-auth'] = req.headers.authorization.value;
  }
  if (req.headers['x-superagent-scanner'] && req.headers['x-superagent-scanner'].value) {
    customHeaders['x-sa-scanner'] = req.headers['x-superagent-scanner'].value;
  }
  if (req.cookies && req.cookies.sa_trip && req.cookies.sa_trip.value) {
    customHeaders['x-sa-trip'] = req.cookies.sa_trip.value;
  }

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
