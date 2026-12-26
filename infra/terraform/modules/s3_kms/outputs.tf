output "kms_arns" { value = { for k, v in aws_kms_key.this : k => v.arn } }
output "buckets" {
  value      = { for k, v in aws_s3_bucket.this : k => { id = v.id, arn = v.arn } }
  depends_on = [aws_s3_bucket_policy.this] # the load balancer checks that it can write its logs before it starts
}
