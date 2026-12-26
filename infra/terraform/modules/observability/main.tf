data "aws_region" "this" {}

resource "aws_sns_topic" "alarms" {
  name              = "${var.name}-alarms"
  kms_master_key_id = var.kms_key_arn
}

# PagerDuty's CloudWatch integration address, or a Slack relay. Kept out of the state file's plain listing with `sensitive`.
resource "aws_sns_topic_subscription" "pager" {
  count                  = var.pager_enabled ? 1 : 0
  topic_arn              = aws_sns_topic.alarms.arn
  protocol               = "https"
  endpoint               = var.pager_url
  endpoint_auto_confirms = true
}

resource "aws_sns_topic_subscription" "email" {
  for_each  = toset(var.alarm_emails)
  topic_arn = aws_sns_topic.alarms.arn
  protocol  = "email"
  endpoint  = each.key
}

locals {
  own = { Environment = var.environment }
  db  = { DBInstanceIdentifier = var.db_identifier }
  alarms = {
    stream-lag     = { ns = "Cybershield", metric = "stream_lag", dims = local.own, stat = "Maximum", over = 10000, minutes = 5, missing = "breaching", text = "More than 10,000 events are waiting, or the scheduler stopped reporting. Runbook: docs/runbooks/ingest-lag.md" }
    dead-letters   = { ns = "Cybershield", metric = "dead_letters", dims = local.own, stat = "Maximum", over = 100, minutes = 15, missing = "notBreaching", text = "More than 100 events could not be processed. Runbook: docs/runbooks/ingest-lag.md" }
    scan-queue     = { ns = "Cybershield", metric = "queue_scans", dims = local.own, stat = "Maximum", over = 100, minutes = 30, missing = "notBreaching", text = "More than 100 scans have waited for half an hour." }
    db-cpu         = { ns = "AWS/RDS", metric = "CPUUtilization", dims = local.db, stat = "Average", over = 80, minutes = 10, missing = "breaching", text = "Database CPU is above 80%. Runbook: docs/runbooks/database.md" }
    db-connections = { ns = "AWS/RDS", metric = "DatabaseConnections", dims = local.db, stat = "Maximum", over = var.max_db_connections, minutes = 5, missing = "notBreaching", text = "The database is running out of connections. Runbook: docs/runbooks/database.md" }
    db-replica-lag = { ns = "AWS/RDS", metric = "ReplicaLag", dims = local.db, stat = "Maximum", over = 60, minutes = 10, missing = "notBreaching", text = "The read copy is more than a minute behind." }
    redis-memory   = { ns = "AWS/ElastiCache", metric = "DatabaseMemoryUsagePercentage", dims = { ReplicationGroupId = var.redis_id }, stat = "Maximum", over = 75, minutes = 5, missing = "notBreaching", text = "Redis refuses new events when it is full. Runbook: docs/runbooks/ingest-lag.md" }
    api-slow       = { ns = "AWS/ApplicationELB", metric = "TargetResponseTime", dims = { LoadBalancer = var.load_balancer_suffix }, stat = "p95", over = 0.5, minutes = 10, missing = "notBreaching", text = "The slowest 5% of requests take longer than half a second." }
  }
}

resource "aws_cloudwatch_metric_alarm" "this" {
  for_each            = local.alarms
  alarm_name          = "${var.name}-${each.key}"
  alarm_description   = each.value.text
  namespace           = each.value.ns
  metric_name         = each.value.metric
  dimensions          = each.value.dims
  statistic           = startswith(each.value.stat, "p") ? null : each.value.stat
  extended_statistic  = startswith(each.value.stat, "p") ? each.value.stat : null
  comparison_operator = "GreaterThanThreshold"
  threshold           = each.value.over
  period              = 60
  evaluation_periods  = each.value.minutes
  treat_missing_data  = each.value.missing
  alarm_actions       = [aws_sns_topic.alarms.arn]
  ok_actions          = [aws_sns_topic.alarms.arn]
}

resource "aws_cloudwatch_metric_alarm" "db_storage" {
  alarm_name          = "${var.name}-db-storage"
  alarm_description   = "Less than 10 GB of database storage is free. Runbook: docs/runbooks/database.md"
  namespace           = "AWS/RDS"
  metric_name         = "FreeStorageSpace"
  dimensions          = local.db
  statistic           = "Minimum"
  comparison_operator = "LessThanThreshold"
  threshold           = 10 * 1024 * 1024 * 1024
  period              = 300
  evaluation_periods  = 1
  alarm_actions       = [aws_sns_topic.alarms.arn]
}

# The API error alarm lives with the service because a deploy watches it too. This one pages people.
resource "aws_cloudwatch_composite_alarm" "api_errors" {
  alarm_name        = "${var.name}-api-errors-page"
  alarm_description = "More than 1% of API requests failed for 5 minutes. Runbook: docs/runbooks/api-errors.md"
  alarm_rule        = "ALARM(\"${var.api_error_alarm}\")"
  alarm_actions     = [aws_sns_topic.alarms.arn]
  ok_actions        = [aws_sns_topic.alarms.arn]
}

resource "aws_cloudwatch_dashboard" "this" {
  dashboard_name = var.name
  dashboard_body = jsonencode({ widgets = [
    for i, w in [
      { title = "Requests and server errors", metrics = [["AWS/ApplicationELB", "RequestCount", "LoadBalancer", var.load_balancer_suffix, { stat = "Sum" }], [".", "HTTPCode_Target_5XX_Count", ".", ".", { stat = "Sum" }]] },
      { title = "Response time, slowest 5% (s)", metrics = [["AWS/ApplicationELB", "TargetResponseTime", "LoadBalancer", var.load_balancer_suffix, { stat = "p95" }]] },
      { title = "Waiting events", metrics = [["Cybershield", "stream_lag", "Environment", var.environment, { stat = "Maximum" }], [".", "dead_letters", ".", ".", { stat = "Maximum" }]] },
      { title = "Waiting jobs", metrics = [for q in ["scans", "correlator", "reports", "notifications", "ml"] : ["Cybershield", "queue_${q}", "Environment", var.environment, { stat = "Maximum" }]] },
      { title = "Database CPU %", metrics = [["AWS/RDS", "CPUUtilization", "DBInstanceIdentifier", var.db_identifier]] },
      { title = "Redis memory %", metrics = [["AWS/ElastiCache", "DatabaseMemoryUsagePercentage", "ReplicationGroupId", var.redis_id]] },
    ] : { type = "metric", x = (i % 2) * 12, y = floor(i / 2) * 6, width = 12, height = 6, properties = { title = w.title, metrics = w.metrics, region = data.aws_region.this.region, period = 60, view = "timeSeries" } }
  ] })
}

# Warns before the bill grows: at 80% of the month's budget, and when the forecast passes 100%.
resource "aws_budgets_budget" "monthly" {
  count        = var.monthly_budget_usd > 0 && length(var.alarm_emails) > 0 ? 1 : 0
  name         = "${var.name}-monthly"
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  dynamic "notification" {
    for_each = { ACTUAL = 80, FORECASTED = 100 }
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "PERCENTAGE"
      notification_type          = notification.key
      subscriber_email_addresses = var.alarm_emails
    }
  }
}
