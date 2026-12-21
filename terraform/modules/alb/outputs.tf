output "waf_rule_group_arn" {
  value       = aws_wafv2_rule_group.site_guard.arn
  description = "Reference this ARN in a rule_group_reference_statement at priority 0 of your REGIONAL aws_wafv2_web_acl."
}

output "waf_rule_group_id" {
  value       = aws_wafv2_rule_group.site_guard.id
  description = "ID of the Superagent Site Guard WAFv2 Rule Group."
}

output "sync_lambda_arn" {
  value       = aws_lambda_function.sync.arn
  description = "ARN of the 1-minute Site Guard WAF sync Lambda."
}

output "decoy_lambda_arn" {
  value       = aws_lambda_function.decoy.arn
  description = "ARN of the Site Guard decoy Lambda target."
}

output "decoy_target_group_arn" {
  value       = aws_lb_target_group.decoy.arn
  description = "ARN of the ALB Lambda target group serving tagged decoy requests."
}
