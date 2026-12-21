output "waf_rule_group_arn" {
  value       = aws_wafv2_rule_group.site_guard.arn
  description = "Reference this ARN in a rule_group_reference_statement at priority 0 of your CLOUDFRONT aws_wafv2_web_acl."
}

output "cloudfront_function_arn" {
  value       = var.create_cloudfront_functions ? aws_cloudfront_function.decoy_router[0].arn : null
  description = "Attach this ARN as a viewer-request function association on your CloudFront cache behavior(s) (null when create_cloudfront_functions = false)."
}

output "cloudfront_response_function_arn" {
  value       = var.create_cloudfront_functions ? aws_cloudfront_function.decoy_response[0].arn : null
  description = "Attach this ARN as a viewer-response function association on your CloudFront cache behavior(s) so Set-Cookie: sa_trip is preserved under any Cache Policy (null when create_cloudfront_functions = false)."
}

output "decoy_function_url" {
  value       = local.decoy_origin_url
  description = "HTTPS endpoint (Lambda Function URL or API Gateway HTTP API) used as the dynamic decoy origin by the CloudFront Function."
}

output "decoy_function_url_host" {
  value       = local.decoy_url_host
  description = "Bare hostname of the dynamic decoy origin for custom CloudFront Function composition."
}

output "decoy_marker_secret" {
  value       = random_password.marker_secret.result
  sensitive   = true
  description = "Shared secret inserted by AWS WAF in x-amzn-waf-sa-decoy for custom CloudFront Function composition."
}

output "viewer_request_helper_js" {
  value       = local.viewer_request_helper_js
  sensitive   = true
  description = "Pre-wired cloudfront-js-2.0 helper defining saSiteGuardRouteDecoy(event). Prepend to an existing viewer-request CloudFront Function and add: if (saSiteGuardRouteDecoy(event)) return event.request;"
}

output "viewer_response_helper_js" {
  value       = local.viewer_response_helper_js
  description = "Pre-wired cloudfront-js-2.0 helper defining saSiteGuardResponse(event). Prepend to an existing viewer-response CloudFront Function and return saSiteGuardResponse(event);"
}

output "sync_lambda_arn" {
  value       = aws_lambda_function.sync.arn
  description = "ARN of the 1-minute Site Guard WAF sync Lambda."
}
