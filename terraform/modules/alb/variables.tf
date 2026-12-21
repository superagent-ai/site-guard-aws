variable "name_prefix" {
  type        = string
  default     = "superagent-site-guard"
  description = "Prefix applied to AWS resources created by this module."
}

variable "site_key_ssm_parameter" {
  type        = string
  description = "SSM Parameter Store name (SecureString) containing SUPERAGENT_SITE_KEY."
}

variable "alb_listener_arn" {
  type        = string
  description = "ARN of the Application Load Balancer listener (HTTPS/HTTP) where Site Guard manages decoy path rules in a reserved priority band."
}

variable "origin_target_group_arn" {
  type        = string
  description = "ARN of your primary origin ALB target group (used for Decoy Lambda origin passthrough and rotation re-probe rules)."
}

variable "alb_rule_base_priority" {
  type        = number
  default     = 10
  description = "Start of the 20-priority reserved band (default 10-29, valid range 1-49980) for Site Guard ALB decoy listener rules."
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
  description = "Immutable WCU capacity reserved for the Site Guard AWS WAFv2 Rule Group."
}

variable "scope_to_hostname" {
  type        = bool
  default     = false
  description = "Set true if the Web ACL protects multiple hostnames and Site Guard should match only this site's Host header."
}

variable "bot_control_enabled" {
  type        = bool
  default     = false
  description = "Set true if your Web ACL runs AWS Managed Rules Bot Control before Site Guard so verified bots are labeled sanctioned."
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Tags applied to all created AWS resources."
}
