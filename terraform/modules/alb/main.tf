data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

resource "random_password" "marker_secret" {
  length  = 32
  special = false
}

resource "random_password" "passthrough_secret" {
  length  = 32
  special = false
}

locals {
  src_dir       = "${path.module}/../../../src"
  metric_prefix = replace(var.name_prefix, "/[^A-Za-z0-9]/", "")
  billing_param = "/${trimprefix(var.name_prefix, "/")}/billing-state"
  ip_set_defs = {
    allowlistV4 = { name = "${var.name_prefix}-allowlist-v4", version = "IPV4" }
    allowlistV6 = { name = "${var.name_prefix}-allowlist-v6", version = "IPV6" }
    unblockedV4 = { name = "${var.name_prefix}-unblocked-v4", version = "IPV4" }
    unblockedV6 = { name = "${var.name_prefix}-unblocked-v6", version = "IPV6" }
    blockedV4   = { name = "${var.name_prefix}-blocked-v4", version = "IPV4" }
    blockedV6   = { name = "${var.name_prefix}-blocked-v6", version = "IPV6" }
    escalatedV4 = { name = "${var.name_prefix}-escalated-v4", version = "IPV4" }
    escalatedV6 = { name = "${var.name_prefix}-escalated-v6", version = "IPV6" }
  }
}

# ── AWS WAFv2 IP Sets, RegexPatternSet & Rule Group (Sync Lambda owns contents) ──

resource "aws_wafv2_ip_set" "sets" {
  for_each           = local.ip_set_defs
  name               = each.value.name
  scope              = "REGIONAL"
  ip_address_version = each.value.version
  addresses          = []
  tags               = var.tags

  lifecycle {
    ignore_changes = [addresses]
  }
}

resource "aws_wafv2_regex_pattern_set" "decoys" {
  name        = "${var.name_prefix}-decoys"
  scope       = "REGIONAL"
  description = "Superagent Site Guard active decoy path patterns (managed by Sync Lambda)"
  tags        = var.tags

  lifecycle {
    ignore_changes = [regular_expression]
  }
}

resource "aws_wafv2_rule_group" "site_guard" {
  name        = "${var.name_prefix}-rules"
  scope       = "REGIONAL"
  capacity    = var.waf_rule_group_capacity
  description = "Superagent Site Guard WAF rules (managed by Sync Lambda)"
  tags        = var.tags

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${local.metric_prefix}RuleGroup"
    sampled_requests_enabled   = true
  }

  lifecycle {
    ignore_changes = [description, rule, custom_response_body]
  }
}

# ── Lambda packaging (zero external npm dependencies; uses Node.js 22 built-in AWS SDK v3) ──

data "archive_file" "runtime" {
  type        = "zip"
  output_path = "${path.module}/.build/${var.name_prefix}-runtime.zip"

  source {
    content  = file("${local.src_dir}/matcher.mjs")
    filename = "matcher.mjs"
  }
  source {
    content  = file("${local.src_dir}/waf-rules.mjs")
    filename = "waf-rules.mjs"
  }
  source {
    content  = file("${local.src_dir}/sync-lambda.mjs")
    filename = "sync-lambda.mjs"
  }
  source {
    content  = file("${local.src_dir}/decoy-lambda.mjs")
    filename = "decoy-lambda.mjs"
  }
}

# ── Fast-sync SQS queue (debounces immediate IP-set syncs from Decoy Lambda) ──

resource "aws_sqs_queue" "fast_sync" {
  name                       = "${var.name_prefix}-fast-sync"
  visibility_timeout_seconds = 60
  message_retention_seconds  = 300
  tags                       = var.tags
}

# ── IAM Roles (least privilege) ──

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "sync" {
  name               = "${var.name_prefix}-sync-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = var.tags
}

resource "aws_iam_role_policy_attachment" "sync_logs" {
  role       = aws_iam_role.sync.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

data "aws_iam_policy_document" "sync_policy" {
  statement {
    actions = [
      "wafv2:GetIPSet",
      "wafv2:UpdateIPSet",
      "wafv2:GetRegexPatternSet",
      "wafv2:UpdateRegexPatternSet",
      "wafv2:GetRuleGroup",
      "wafv2:UpdateRuleGroup",
    ]
    resources = concat(
      [aws_wafv2_rule_group.site_guard.arn, aws_wafv2_regex_pattern_set.decoys.arn],
      [for s in aws_wafv2_ip_set.sets : s.arn],
    )
  }

  statement {
    actions   = ["ssm:GetParameter"]
    resources = ["arn:aws:ssm:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:parameter/${trimprefix(var.site_key_ssm_parameter, "/")}"]
  }

  statement {
    actions   = ["ssm:GetParameter", "ssm:PutParameter"]
    resources = ["arn:aws:ssm:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:parameter/${trimprefix(local.billing_param, "/")}"]
  }

  statement {
    actions   = ["cloudwatch:GetMetricStatistics"]
    resources = ["*"]
  }

  statement {
    actions = [
      "sqs:ReceiveMessage",
      "sqs:DeleteMessage",
      "sqs:GetQueueAttributes",
    ]
    resources = [aws_sqs_queue.fast_sync.arn]
  }

  statement {
    actions = [
      "elasticloadbalancing:DescribeRules",
      "elasticloadbalancing:CreateRule",
      "elasticloadbalancing:ModifyRule",
      "elasticloadbalancing:DeleteRule",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "sync" {
  name   = "${var.name_prefix}-sync-policy"
  role   = aws_iam_role.sync.id
  policy = data.aws_iam_policy_document.sync_policy.json
}

resource "aws_iam_role" "decoy" {
  name               = "${var.name_prefix}-decoy-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = var.tags
}

resource "aws_iam_role_policy_attachment" "decoy_logs" {
  role       = aws_iam_role.decoy.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

data "aws_iam_policy_document" "decoy_policy" {
  statement {
    actions   = ["ssm:GetParameter"]
    resources = ["arn:aws:ssm:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:parameter/${trimprefix(var.site_key_ssm_parameter, "/")}"]
  }

  statement {
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.fast_sync.arn]
  }
}

resource "aws_iam_role_policy" "decoy" {
  name   = "${var.name_prefix}-decoy-policy"
  role   = aws_iam_role.decoy.id
  policy = data.aws_iam_policy_document.decoy_policy.json
}

# ── Sync Lambda (1-min EventBridge + SQS fast-sync; reserved concurrency = 1) ──

resource "aws_lambda_function" "sync" {
  function_name                  = "${var.name_prefix}-sync"
  role                           = aws_iam_role.sync.arn
  runtime                        = "nodejs22.x"
  architectures                  = ["arm64"]
  handler                        = "sync-lambda.handler"
  filename                       = data.archive_file.runtime.output_path
  source_code_hash               = data.archive_file.runtime.output_base64sha256
  timeout                        = 45
  memory_size                    = 256
  reserved_concurrent_executions = 1
  tags                           = var.tags

  environment {
    variables = {
      SUPERAGENT_URL              = var.superagent_url
      SITE_KEY_SSM_PARAMETER      = var.site_key_ssm_parameter
      BILLING_STATE_SSM_PARAMETER = local.billing_param
      WAF_SCOPE                   = "REGIONAL"
      WAF_RULE_GROUP_ID           = aws_wafv2_rule_group.site_guard.id
      WAF_RULE_GROUP_NAME         = aws_wafv2_rule_group.site_guard.name
      WAF_DECOY_REGEX_SET_ID      = aws_wafv2_regex_pattern_set.decoys.id
      WAF_DECOY_REGEX_SET_NAME    = aws_wafv2_regex_pattern_set.decoys.name
      WAF_DECOY_REGEX_SET_ARN     = aws_wafv2_regex_pattern_set.decoys.arn
      WAF_METRIC_PREFIX           = local.metric_prefix
      DECOY_MARKER_SECRET         = random_password.marker_secret.result
      PASSTHROUGH_SECRET          = random_password.passthrough_secret.result
      SCOPE_TO_HOSTNAME           = tostring(var.scope_to_hostname)
      BOT_CONTROL_ENABLED         = tostring(var.bot_control_enabled)
      ALB_LISTENER_ARN            = var.alb_listener_arn
      ALB_DECOY_TG_ARN            = aws_lb_target_group.decoy.arn
      ALB_ORIGIN_TG_ARN           = var.origin_target_group_arn
      ALB_RULE_BASE_PRIORITY      = tostring(var.alb_rule_base_priority)
      WAF_IP_SETS_JSON = jsonencode({
        for k, s in aws_wafv2_ip_set.sets : k => {
          id   = s.id
          name = s.name
          arn  = s.arn
        }
      })
    }
  }
}

resource "aws_cloudwatch_event_rule" "sync_schedule" {
  name                = "${var.name_prefix}-sync-1m"
  schedule_expression = "rate(1 minute)"
  tags                = var.tags
}

resource "aws_cloudwatch_event_target" "sync_schedule" {
  rule = aws_cloudwatch_event_rule.sync_schedule.name
  arn  = aws_lambda_function.sync.arn
}

resource "aws_lambda_permission" "eventbridge_sync" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.sync.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.sync_schedule.arn
}

resource "aws_lambda_event_source_mapping" "fast_sync" {
  event_source_arn                   = aws_sqs_queue.fast_sync.arn
  function_name                      = aws_lambda_function.sync.arn
  batch_size                         = 10
  maximum_batching_window_in_seconds = 3
}

# ── Decoy Lambda + ALB Target Group + One Static Listener Rule ──

resource "aws_lambda_function" "decoy" {
  function_name    = "${var.name_prefix}-decoy"
  role             = aws_iam_role.decoy.arn
  runtime          = "nodejs22.x"
  architectures    = ["arm64"]
  handler          = "decoy-lambda.handler"
  filename         = data.archive_file.runtime.output_path
  source_code_hash = data.archive_file.runtime.output_base64sha256
  timeout          = 10
  memory_size      = 256
  tags             = var.tags

  environment {
    variables = {
      SUPERAGENT_URL         = var.superagent_url
      SITE_KEY_SSM_PARAMETER = var.site_key_ssm_parameter
      ORIGIN_URL             = var.origin_url
      DECOY_MARKER_SECRET    = random_password.marker_secret.result
      PASSTHROUGH_SECRET     = random_password.passthrough_secret.result
      FAST_SYNC_SQS_URL      = aws_sqs_queue.fast_sync.url
      ALB_PATH_ROUTING       = "true"
    }
  }
}

resource "aws_lb_target_group" "decoy" {
  name        = substr("${var.name_prefix}-decoy", 0, 32)
  target_type = "lambda"
  tags        = var.tags
}

resource "aws_lambda_permission" "alb_decoy" {
  statement_id  = "AllowAlbInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.decoy.function_name
  principal     = "elasticloadbalancing.amazonaws.com"
  source_arn    = aws_lb_target_group.decoy.arn
}

resource "aws_lb_target_group_attachment" "decoy" {
  target_group_arn = aws_lb_target_group.decoy.arn
  target_id        = aws_lambda_function.decoy.arn
  depends_on       = [aws_lambda_permission.alb_decoy]
}
