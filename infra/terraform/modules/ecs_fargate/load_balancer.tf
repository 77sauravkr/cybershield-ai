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
  for_each             = merge([for k, s in local.web : { "${k}-blue" = merge(s, { service = k }), "${k}-green" = merge(s, { service = k }) }]...)
  name                 = substr("${var.environment}-${each.key}", 0, 32)
  vpc_id               = var.vpc_id
  target_type          = "ip"
  protocol             = "HTTP"
  port                 = each.value.port
  deregistration_delay = 30
  health_check {
    path                = each.value.service == "api" ? "/api/v1/health" : "/healthz"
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
