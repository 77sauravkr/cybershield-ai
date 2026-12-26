output "load_balancer" { value = { arn = aws_lb.this.arn, suffix = aws_lb.this.arn_suffix, dns = aws_lb.this.dns_name, zone_id = aws_lb.this.zone_id } }
output "cluster" { value = aws_ecs_cluster.this.name }
output "repositories" { value = { for k, r in aws_ecr_repository.this : k => r.repository_url } }
output "deploy_role_arn" { value = one(aws_iam_role.deploy[*].arn) }
output "job_network" { value = { subnets = var.subnet_ids["app"], security_groups = [var.security_group_ids["worker"]] } }
output "container_definitions" { value = { for k, t in aws_ecs_task_definition.this : k => t.container_definitions } }
output "app_log_group" { value = aws_cloudwatch_log_group.app.name }
output "api_error_alarm" { value = aws_cloudwatch_metric_alarm.api_errors.alarm_name }
