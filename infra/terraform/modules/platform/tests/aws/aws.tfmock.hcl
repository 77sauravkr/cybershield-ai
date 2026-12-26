# Stand-in answers in the shape AWS gives, so the provider's own checks run on every value.
mock_data "aws_availability_zones" {
  defaults = { names = ["ap-south-1a", "ap-south-1b", "ap-south-1c"] }
}
mock_data "aws_region" {
  defaults = { region = "ap-south-1" }
}
mock_data "aws_caller_identity" {
  defaults = { account_id = "111122223333" }
}
mock_data "aws_iam_policy_document" {
  defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
}
mock_resource "aws_db_instance" {
  defaults = { master_user_secret = [{ secret_arn = "arn:aws:secretsmanager:ap-south-1:111122223333:secret:rds!db-1", kms_key_id = "k", secret_status = "active" }] }
}
mock_resource "aws_acm_certificate" {
  defaults = {
    arn                       = "arn:aws:acm:ap-south-1:111122223333:certificate/c"
    domain_validation_options = [{ domain_name = "app.example.com", resource_record_name = "_x", resource_record_type = "CNAME", resource_record_value = "_y" }]
  }
}
mock_resource "aws_lb" {
  defaults = { arn = "arn:aws:elasticloadbalancing:ap-south-1:111122223333:loadbalancer/app/x/50dc6c495c0c9188", arn_suffix = "app/x/50dc6c495c0c9188" }
}
mock_resource "aws_lb_listener" {
  defaults = { arn = "arn:aws:elasticloadbalancing:ap-south-1:111122223333:listener/app/x/50dc6c495c0c9188/f2f7dc8efc522ab2" }
}
mock_resource "aws_lb_listener_rule" {
  defaults = { arn = "arn:aws:elasticloadbalancing:ap-south-1:111122223333:listener-rule/app/x/50dc6c495c0c9188/f2f7dc8efc522ab2/9683b2d02a6cabee" }
}
mock_resource "aws_lb_target_group" {
  defaults = { arn = "arn:aws:elasticloadbalancing:ap-south-1:111122223333:targetgroup/x/50dc6c495c0c9188" }
}
mock_resource "aws_sns_topic" {
  defaults = { arn = "arn:aws:sns:ap-south-1:111122223333:x" }
}
mock_resource "aws_kms_key" {
  defaults = { arn = "arn:aws:kms:ap-south-1:111122223333:key/12345678-1234-1234-1234-123456789012" }
}
mock_resource "aws_iam_role" {
  defaults = { arn = "arn:aws:iam::111122223333:role/x" }
}
mock_resource "aws_cloudwatch_log_group" {
  defaults = { arn = "arn:aws:logs:ap-south-1:111122223333:log-group:x" }
}
mock_resource "aws_wafv2_web_acl" {
  defaults = { arn = "arn:aws:wafv2:ap-south-1:111122223333:regional/webacl/x/1" }
}
mock_resource "aws_ecs_cluster" {
  defaults = { arn = "arn:aws:ecs:ap-south-1:111122223333:cluster/x" }
}
mock_resource "aws_ecs_task_definition" {
  defaults = { arn = "arn:aws:ecs:ap-south-1:111122223333:task-definition/x:1" }
}
mock_resource "aws_secretsmanager_secret" {
  defaults = { arn = "arn:aws:secretsmanager:ap-south-1:111122223333:secret:x-AbCdEf" }
}
mock_resource "aws_s3_bucket" {
  defaults = { arn = "arn:aws:s3:::x" }
}
mock_resource "aws_ecr_repository" {
  defaults = { arn = "arn:aws:ecr:ap-south-1:111122223333:repository/x" }
}
mock_resource "aws_s3_object" {
  defaults = { arn = "arn:aws:s3:::x/fluent-bit.conf" }
}
mock_resource "aws_opensearch_domain" {
  defaults = { arn = "arn:aws:es:ap-south-1:111122223333:domain/x" }
}
mock_resource "aws_cloudwatch_metric_alarm" {
  defaults = { arn = "arn:aws:cloudwatch:ap-south-1:111122223333:alarm:x" }
}
mock_ephemeral "aws_secretsmanager_secret_version" {
  defaults = { secret_string = "0123456789abcdef0123" }
}
