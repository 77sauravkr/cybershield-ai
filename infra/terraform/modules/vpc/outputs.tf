output "vpc_id" { value = aws_vpc.this.id }
output "subnet_ids" { value = local.by_tier }
output "security_group_ids" { value = { for k, g in aws_security_group.this : k => g.id } }
output "scanner_ip" { value = aws_eip.nat["scanner"].public_ip }
