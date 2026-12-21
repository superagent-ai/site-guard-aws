variable "name_prefix" {
  type        = string
  default     = "superagent-site-guard-cf"
  description = "Prefix applied to AWS resources created by this module (must deploy in us-east-1)."
}

variable "site_key_ssm_parameter" {
  type        = string
  description = "SSM Parameter Store name (SecureString, in us-east-1) containing SUPERAGENT_SITE_KEY."
}

variable "origin_url" {
  type        = string
  description = "Base URL of your origin (e.g. https://app.example.com) used when merging /robots.txt, /llms.txt, and non-GET API decoys."
}

variable "superagent_url" {
  type        = string
  default     = "https://www.superagent.sh"
  description = "Superagent API base URL."
}

variable "waf_rule_group_capacity" {
  type        = number
  default     = 250
  description = "Immutable WCU capacity reserved for the Site Guard CLOUDFRONT-scoped AWS WAFv2 Rule Group."
}

variable "scope_to_hostname" {
  type        = bool
  default     = false
  description = "Set true if the Web ACL protects multiple hostnames and Site Guard should match only this site's Host header."
}

variable "bot_control_enabled" {
  type        = bool
  default     = false
  description = "Set true if your Web ACL runs AWS Managed Rules Bot Control before Site Guard."
}

variable "create_cloudfront_functions" {
  type        = bool
  default     = true
  description = "Set false if your CloudFront cache behavior already has viewer-request / viewer-response functions and you compose using the viewer_request_helper_js and viewer_response_helper_js outputs."
}

variable "use_api_gateway_origin" {
  type        = bool
  default     = false
  description = "Set true to front the Decoy Lambda with an API Gateway HTTP API (payload v2.0) instead of a public Lambda Function URL (passes AWS Security Hub lambda-function-public-access-prohibited while preserving POST body support)."
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Tags applied to all created AWS resources."
}
