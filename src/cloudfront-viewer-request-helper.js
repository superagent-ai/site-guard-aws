// Composable Site Guard viewer-request helper for existing CloudFront Functions
// (runtime: cloudfront-js-2.0). Prepend this block above your existing handler
// and add one line at the top of handler(event):
//
//   if (saSiteGuardRouteDecoy(event)) return event.request;
//
import __saCf from 'cloudfront';

var __SA_MARKER = '__DECOY_MARKER_SECRET__';
var __SA_DECOY_ORIGIN = '__DECOY_LAMBDA_URL_HOST__';

function saSiteGuardRouteDecoy(event) {
  var req = event.request;
  var tag = req.headers['x-amzn-waf-sa-decoy'];
  if (!tag || tag.value !== __SA_MARKER) {
    return false;
  }

  var origUri = req.uri || '/';
  req.uri = '/__sa_decoy/' + event.context.requestId + origUri;

  var customHeaders = {
    'x-sa-orig-uri': origUri,
    'x-sa-client-ip': event.viewer && event.viewer.ip ? event.viewer.ip : '',
    'x-sa-marker': __SA_MARKER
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

  __saCf.updateRequestOrigin({
    domainName: __SA_DECOY_ORIGIN,
    customHeaders: customHeaders,
    customOriginConfig: {
      port: 443,
      protocol: 'https',
      sslProtocols: ['TLSv1.2']
    }
  });

  return true;
}
