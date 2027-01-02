# The one public entrance, behind the web application firewall.
#trivy:ignore:AWS-0053
resource "aws_lb" "this" {
  name                       = var.name
  load_balancer_type         = "application"
  subnets                    = var.subnet_ids["public"]
  security_groups            = [var.security_group_ids["alb"]]
  drop_invalid_header_fields = true
  enable_deletion_protection = var.protect
  idle_timeout               = 120 # live updates keep a WebSocket open and ping every 30 seconds
  access_logs {
    bucket  = var.buckets["access-logs"].id
    enabled = true
  }
}

resource "aws_lb_target_group" "this" {
  for_each             = merge([for k, s in local.targets : { "${k}-blue" = s, "${k}-green" = s }]...)
  name                 = substr("${var.environment}-${each.key}", 0, 32)
  vpc_id               = var.vpc_id
  target_type          = "ip"
  protocol             = "HTTP"
  port                 = each.value.port
  deregistration_delay = 30
  health_check {
    path                = each.value.port == 8000 ? "/api/v1/health" : "/healthz"
    interval            = 10
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.this.arn
  port              = 80
  protocol          = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.this.arn
  port              = 443
  protocol          = "HTTPS"
  certificate_arn   = var.certificate_arn
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06" # TLS 1.3, with 1.2 as the minimum
  # Requests for any other host name, including the bare address, get nothing.
  default_action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      message_body = "Not found"
      status_code  = "404"
    }
  }
}

resource "aws_lb_listener_rule" "this" {
  for_each     = local.web
  listener_arn = aws_lb_listener.https.arn
  priority     = each.key == "api" ? 10 : 20
  condition {
    host_header { values = [var.domain_name] }
  }
  dynamic "condition" {
    for_each = each.key == "api" ? [1] : []
    content {
      path_pattern { values = ["/api/*", "/ws/*"] }
    }
  }
  action {
    type = "forward"
    forward {
      target_group {
        arn    = aws_lb_target_group.this["${each.key}-blue"].arn
        weight = 100
      }
      target_group {
        arn    = aws_lb_target_group.this["${each.key}-green"].arn
        weight = 0
      }
    }
  }
  # ECS moves the weights during a deploy.
  lifecycle { ignore_changes = [action] }
}

# The API reads a scanner agent's certificate from this header. Only the listener below may set it, so a visitor who sends it is refused.
resource "aws_lb_listener_rule" "forged_certificate" {
  listener_arn = aws_lb_listener.https.arn
  priority     = 1
  condition {
    http_header {
      http_header_name = "X-Amzn-Mtls-Clientcert"
      values           = ["*"]
    }
  }
  action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      message_body = "Forbidden"
      status_code  = "403"
    }
  }
}

# Mutual TLS for scanner agents and bank feeds, on its own port so that browsers are never asked for a certificate. The load
# balancer checks that the caller holds the private key; the API compares the certificate with the fingerprint registered for
# that agent or ingestion key.
resource "aws_lb_listener" "agents" {
  count             = var.agent_mtls_enabled ? 1 : 0
  load_balancer_arn = aws_lb.this.arn
  port              = 8443
  protocol          = "HTTPS"
  certificate_arn   = var.certificate_arn
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  mutual_authentication { mode = "passthrough" }
  default_action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      message_body = "Not found"
      status_code  = "404"
    }
  }
}

resource "aws_lb_listener_rule" "agents" {
  count        = var.agent_mtls_enabled ? 1 : 0
  listener_arn = aws_lb_listener.agents[0].arn
  priority     = 10
  condition {
    host_header { values = [var.domain_name] }
  }
  condition {
    path_pattern { values = ["/api/v1/agents/pull", "/api/v1/agents/jobs/*", "/api/v1/bankshield/events", "/api/v1/fraudsense/transactions"] }
  }
  action {
    type = "forward"
    forward {
      target_group {
        arn    = aws_lb_target_group.this["agents-blue"].arn
        weight = 100
      }
      target_group {
        arn    = aws_lb_target_group.this["agents-green"].arn
        weight = 0
      }
    }
  }
  lifecycle { ignore_changes = [action] }
}

# Rolls a bad deploy back on its own: more than 1% server errors for five minutes.
resource "aws_cloudwatch_metric_alarm" "api_errors" {
  alarm_name          = "${var.name}-api-5xx"
  alarm_description   = "More than 1% of API requests failed for 5 minutes. Runbook: docs/runbooks/api-errors.md"
  comparison_operator = "GreaterThanThreshold"
  threshold           = 1
  evaluation_periods  = 5
  datapoints_to_alarm = 5
  treat_missing_data  = "notBreaching"
  metric_query {
    id          = "rate"
    expression  = "IF(total > 20, 100 * errors / total, 0)"
    label       = "Server error %"
    return_data = true
  }
  dynamic "metric_query" {
    for_each = { errors = "HTTPCode_Target_5XX_Count", total = "RequestCount" }
    content {
      id = metric_query.key
      metric {
        namespace   = "AWS/ApplicationELB"
        metric_name = metric_query.value
        period      = 60
        stat        = "Sum"
        dimensions  = { LoadBalancer = aws_lb.this.arn_suffix }
      }
    }
  }
}
