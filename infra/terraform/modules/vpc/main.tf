# Three tiers across availability zones. Scanners sit in their own subnets: they reach the internet, the database and
# Redis, and nothing else inside the network.
data "aws_availability_zones" "this" {
  state = "available"
}

data "aws_region" "this" {}

locals {
  azs   = slice(data.aws_availability_zones.this.names, 0, var.az_count)
  tiers = { public = 0, app = 1, data = 2, scanner = 3 }
  subnets = merge([
    for tier, n in local.tiers : {
      for i, az in local.azs : "${tier}-${i}" => { tier = tier, index = i, az = az, cidr = cidrsubnet(var.cidr, 4, n * 4 + i) }
    }
  ]...)
  nat_count = var.single_nat ? 1 : var.az_count
  by_tier   = { for tier in keys(local.tiers) : tier => [for i in range(var.az_count) : aws_subnet.this["${tier}-${i}"].id] }
}

resource "aws_vpc" "this" {
  cidr_block           = var.cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = var.name }
}

resource "aws_default_security_group" "locked" {
  vpc_id = aws_vpc.this.id
}

resource "aws_subnet" "this" {
  for_each          = local.subnets
  vpc_id            = aws_vpc.this.id
  availability_zone = each.value.az
  cidr_block        = each.value.cidr
  tags              = { Name = "${var.name}-${each.key}" }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = var.name }
}

resource "aws_eip" "nat" {
  for_each = toset(concat([for i in range(local.nat_count) : "app-${i}"], ["scanner"]))
  domain   = "vpc"
  tags     = { Name = "${var.name}-nat-${each.key}" }
}

# Scans leave from their own address, so customers can allow or block exactly that one.
resource "aws_nat_gateway" "this" {
  for_each      = aws_eip.nat
  allocation_id = each.value.id
  subnet_id     = aws_subnet.this[each.key == "scanner" ? "public-0" : replace(each.key, "app-", "public-")].id
  tags          = { Name = "${var.name}-${each.key}" }
  depends_on    = [aws_internet_gateway.this]
}

resource "aws_route_table" "this" {
  for_each = toset(concat(["public", "data", "scanner"], [for i in range(var.az_count) : "app-${i}"]))
  vpc_id   = aws_vpc.this.id
  tags     = { Name = "${var.name}-${each.key}" }
}

resource "aws_route" "public" {
  route_table_id         = aws_route_table.this["public"].id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.this.id
}

resource "aws_route" "app" {
  count                  = var.az_count
  route_table_id         = aws_route_table.this["app-${count.index}"].id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.this["app-${var.single_nat ? 0 : count.index}"].id
}

resource "aws_route" "scanner" {
  route_table_id         = aws_route_table.this["scanner"].id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.this["scanner"].id
}

resource "aws_route_table_association" "this" {
  for_each       = local.subnets
  subnet_id      = aws_subnet.this[each.key].id
  route_table_id = aws_route_table.this[each.value.tier == "app" ? each.key : each.value.tier].id
}

# Second wall behind the scanner's own address checks: these subnets cannot open connections to the public or app tiers.
resource "aws_network_acl" "scanner" {
  vpc_id     = aws_vpc.this.id
  subnet_ids = local.by_tier["scanner"]
  tags       = { Name = "${var.name}-scanner" }

  dynamic "egress" {
    for_each = [for k, s in local.subnets : s.cidr if contains(["public", "app"], s.tier)]
    content {
      rule_no    = 100 + egress.key
      action     = "deny"
      protocol   = "-1"
      cidr_block = egress.value
      from_port  = 0
      to_port    = 0
    }
  }
  egress {
    rule_no    = 200
    action     = "allow"
    protocol   = "-1"
    cidr_block = "0.0.0.0/0"
    from_port  = 0
    to_port    = 0
  }
  ingress {
    rule_no    = 100
    action     = "allow"
    protocol   = "-1"
    cidr_block = "0.0.0.0/0"
    from_port  = 0
    to_port    = 0
  }
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${data.aws_region.this.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [for t in aws_route_table.this : t.id]
  tags              = { Name = "${var.name}-s3" }
}

resource "aws_vpc_endpoint" "interface" {
  for_each            = toset(var.interface_endpoints)
  vpc_id              = aws_vpc.this.id
  service_name        = "com.amazonaws.${data.aws_region.this.region}.${each.key}"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = local.by_tier["data"]
  security_group_ids  = [aws_security_group.this["endpoints"].id]
  tags                = { Name = "${var.name}-${each.key}" }
}

resource "aws_cloudwatch_log_group" "flow" {
  name              = "/${var.name}/vpc-flow"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
}

resource "aws_iam_role" "flow" {
  name = "${var.name}-vpc-flow"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "vpc-flow-logs.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy" "flow" {
  role = aws_iam_role.flow.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"], Resource = "${aws_cloudwatch_log_group.flow.arn}:*" }]
  })
}

resource "aws_flow_log" "this" {
  vpc_id          = aws_vpc.this.id
  traffic_type    = "ALL"
  iam_role_arn    = aws_iam_role.flow.arn
  log_destination = aws_cloudwatch_log_group.flow.arn
}
