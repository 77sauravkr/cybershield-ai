locals {
  groups = {
    alb       = "Public load balancer"
    frontend  = "Web page server"
    api       = "API tasks"
    worker    = "Ingest, model, scheduler and migration tasks"
    scanner   = "Scan tasks with isolated internet access"
    data      = "PostgreSQL, Redis and OpenSearch"
    endpoints = "Private AWS service endpoints"
  }
  tasks = ["api", "worker", "scanner"]
  # name = [group that receives, group that sends, port]
  internal = merge(
    { frontend-alb = ["frontend", "alb", 8080], api-alb = ["api", "alb", 8000] },
    { for p in setproduct(local.tasks, [5432, 6379, 443]) : "data-${p[0]}-${p[1]}" => ["data", p[0], p[1]] },
    { for t in concat(local.tasks, ["frontend"]) : "endpoints-${t}" => ["endpoints", t, 443] },
  )
  internet = merge(
    { for t in ["api", "worker", "frontend"] : "${t}-https" => [t, 443, 443] },
    { worker-smtp = ["worker", 587, 587], api-smtp = ["api", 587, 587], scanner-any = ["scanner", 1, 65535] },
  )
}

resource "aws_security_group" "this" {
  for_each    = local.groups
  name        = "${var.name}-${each.key}"
  description = each.value
  vpc_id      = aws_vpc.this.id
  tags        = { Name = "${var.name}-${each.key}" }
  lifecycle { create_before_destroy = true }
}

resource "aws_vpc_security_group_ingress_rule" "public" {
  for_each          = toset(var.agent_mtls_enabled ? ["80", "443", "8443"] : ["80", "443"])
  security_group_id = aws_security_group.this["alb"].id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = tonumber(each.key)
  to_port           = tonumber(each.key)
  description       = "Visitors; port 80 only redirects"
}

resource "aws_vpc_security_group_ingress_rule" "internal" {
  for_each                     = local.internal
  security_group_id            = aws_security_group.this[each.value[0]].id
  referenced_security_group_id = aws_security_group.this[each.value[1]].id
  ip_protocol                  = "tcp"
  from_port                    = each.value[2]
  to_port                      = each.value[2]
  description                  = each.key
}

resource "aws_vpc_security_group_egress_rule" "internal" {
  for_each                     = local.internal
  security_group_id            = aws_security_group.this[each.value[1]].id
  referenced_security_group_id = aws_security_group.this[each.value[0]].id
  ip_protocol                  = "tcp"
  from_port                    = each.value[2]
  to_port                      = each.value[2]
  description                  = each.key
}

# The platform calls webhooks, sign-in providers, feeds and scan targets anywhere on the internet; its own guard checks each one.
#trivy:ignore:AWS-0104
resource "aws_vpc_security_group_egress_rule" "internet" {
  for_each          = local.internet
  security_group_id = aws_security_group.this[each.value[0]].id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = each.value[1]
  to_port           = each.value[2]
  description       = each.key
}
