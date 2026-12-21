# Site Guard for AWS (AWS WAF + ALB / CloudFront)

Zero-credential, **WAF-First Hybrid** runtime, Terraform modules, and CloudFormation templates for [Superagent Site Guard](https://www.superagent.sh/docs/products/site-guard) on Amazon Web Services.

## Architecture

- **AWS WAFv2 Rule Group** (1 immutable ARN referenced at priority `0` of your existing Web ACL, ~106 WCUs / 250 reserved):
  - Blocks client-spoofed `x-amzn-waf-sa-decoy` headers with `403`.
  - Labels allowlisted IPs, requests carrying `x-superagent-scanner`, and optionally AWS Bot Control verified bots with `sa:sanctioned` (using `Count`, never bypassing your own WAF rules).
  - Blocks `sa_trip=blk*` cookies with `403` immediately (pre-cache on CloudFront, pre-target on ALB).
  - Challenges plain-probe IPs (`3600s` immunity) and high-confidence escalated IPs (`900s` immunity) using AWS WAF's native silent browser **Challenge** action.
  - Tags active decoy paths (with native `URL_DECODE` + `NORMALIZE_PATH_WIN` + `LOWERCASE`) using `x-amzn-waf-sa-decoy` (CloudFront), and on Regional ALB also blocks disguised evasion paths (`//%2eenv`) directly at WAF (`403` + `Set-Cookie: sa_trip=blk`).
- **Decoy routing** (normal traffic never touches Lambda):
  - **Regional ALB (`terraform/modules/alb`, `cloudformation/alb.yaml`)**: Sync Lambda manages compact `path-pattern` ALB Listener Rules in a reserved priority band (default `10–29`, ~5 rules total for all active decoys + `/robots.txt` + `/llms.txt`) pointing to the **Decoy Lambda** target group, with passthrough/probe rules back to your origin target group.
  - **Amazon CloudFront (`terraform/modules/cloudfront`, `cloudformation/cloudfront.yaml`)**: Two tiny `cloudfront-js-2.0` functions — `viewer-request` routes AWS WAF-tagged requests via `cf.updateRequestOrigin()` (HTTPS:443) with URI nonce cache-busting, and `viewer-response` restores `Set-Cookie: sa_trip` on decoy responses so it works out of the box with any Cache Policy (including stock `CachingOptimized`) without touching your cache key or origin request policies.
- **Sync Lambda** (1-minute EventBridge schedule + fast-sync SQS trigger, zero npm dependencies, Node.js 22 built-in AWS SDK v3):
  - Authenticates with `SUPERAGENT_SITE_KEY` from SSM Parameter Store (`SecureString`).
  - Reconciles AWS WAFv2 IP sets, `RegexPatternSet`, `RuleGroup`, and (on ALB) decoy listener rules on diffs only, respecting AWS WAF's 1 TPS quota.
  - Reports free CloudWatch `PassedRequests` billing counts to Superagent.

---

## Quick Start

### 1. Store `SUPERAGENT_SITE_KEY` in SSM Parameter Store

Create an AWS site in Superagent (**DNS → Add site → Amazon Web Services**), copy the generated `SUPERAGENT_SITE_KEY`, and store it in SSM (use `--region us-east-1` for CloudFront):

```bash
aws ssm put-parameter \
  --name /superagent/site-guard/site-key \
  --type SecureString \
  --overwrite \
  --value '<SUPERAGENT_SITE_KEY>'
```

### 2. Deploy via Terraform or 1-Click CloudFormation

#### Regional ALB — Terraform

```hcl
module "site_guard" {
  source = "github.com/superagent-ai/site-guard-aws//terraform/modules/alb?ref=v0.1.0"

  site_key_ssm_parameter  = "/superagent/site-guard/site-key"
  alb_listener_arn        = aws_lb_listener.https.arn
  origin_target_group_arn = aws_lb_target_group.app.arn
  origin_url              = "https://app.example.com"
}
```

Then reference `module.site_guard.waf_rule_group_arn` at priority `0` of your `REGIONAL` `aws_wafv2_web_acl`.

#### Amazon CloudFront (`us-east-1`) — Terraform

```hcl
module "site_guard" {
  source = "github.com/superagent-ai/site-guard-aws//terraform/modules/cloudfront?ref=v0.1.0"

  site_key_ssm_parameter = "/superagent/site-guard/site-key"
  origin_url             = "https://app.example.com"
}
```

Then:
1. Reference `module.site_guard.waf_rule_group_arn` at priority `0` of your `CLOUDFRONT` `aws_wafv2_web_acl`.
2. Attach `module.site_guard.cloudfront_function_arn` (`viewer-request`) and `module.site_guard.cloudfront_response_function_arn` (`viewer-response`) on your distribution's cache behavior.

#### 1-Click CloudFormation (AWS Console)

- **Regional ALB**: [Launch Stack in AWS Console](https://console.aws.amazon.com/cloudformation/home#/stacks/quickcreate?templateURL=https://superagent-site-guard-aws-templates.s3.us-east-1.amazonaws.com/v0.1.0/alb.yaml&stackName=superagent-site-guard) (`cloudformation/alb.yaml`)
- **Amazon CloudFront (`us-east-1`)**: [Launch Stack in AWS Console](https://console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/quickcreate?templateURL=https://superagent-site-guard-aws-templates.s3.us-east-1.amazonaws.com/v0.1.0/cloudfront.yaml&stackName=superagent-site-guard-cf) (`cloudformation/cloudfront.yaml`)

Both templates automatically verify the SHA-256 of the pinned `runtime.zip` GitHub release asset before loading it into Lambda — no S3 upload required, works in any AWS region.

---

## Advanced CloudFront Options

### Composing with Existing CloudFront Functions

AWS CloudFront allows one `viewer-request` and one `viewer-response` CloudFront Function per cache behavior. If your behavior already runs its own functions, set `create_cloudfront_functions = false` and prepend our pre-wired helpers:

```hcl
module "site_guard" {
  source = "github.com/superagent-ai/site-guard-aws//terraform/modules/cloudfront?ref=v0.1.0"

  site_key_ssm_parameter      = "/superagent/site-guard/site-key"
  origin_url                  = "https://app.example.com"
  create_cloudfront_functions = false
}

resource "aws_cloudfront_function" "existing_viewer_request" {
  name    = "my-existing-viewer-request"
  runtime = "cloudfront-js-2.0"
  publish = true
  code    = "${module.site_guard.viewer_request_helper_js}\n${file("${path.module}/viewer-request.js")}"
}
```

Add one line at the top of your existing `viewer-request.js` `handler(event)`:

```js
function handler(event) {
  if (saSiteGuardRouteDecoy(event)) return event.request;
  // ...your existing logic...
}
```

And if your cache behavior doesn't already forward cookies (e.g. `CachingOptimized`), prepend `module.site_guard.viewer_response_helper_js` to your existing `viewer-response` function and finish with `return saSiteGuardResponse(event);`.

### AWS Security Hub Compliance (`use_api_gateway_origin`)

If your AWS environment enforces `lambda-function-public-access-prohibited` (disallowing `AuthType = NONE` Lambda Function URLs), set `use_api_gateway_origin = true` (or `UseApiGatewayOrigin=true` in CloudFormation) to front the Decoy Lambda with an API Gateway HTTP API (payload v2.0) instead.

### Prevent Direct-to-ALB Bypass

When CloudFront fronts an ALB, restrict the ALB with CloudFront VPC Origins or a shared origin-verify header so attackers cannot bypass CloudFront WAF by hitting the ALB directly.

---

## Local Verification & Build

```bash
npm test
node scripts/build-runtime-zip.mjs
```

## License

MIT — Copyright (c) 2026 Superagent Technologies Inc.
