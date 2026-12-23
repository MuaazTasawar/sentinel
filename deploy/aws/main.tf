# Three Sentinel nodes, one per availability zone, for the multi-host and AWS KMS
# runs (docs/testing.md 11.11). Driven by scripts/aws-cluster-test.sh.
#
# What this creates and what it costs: a VPC with three public subnets (no NAT
# gateway), three instances, a KMS key ($1 a month, prorated; scheduled for
# deletion 7 days after `terraform destroy`), an IAM role, a security group
# and an SSH key pair. Destroy it when the run is over.

data "aws_caller_identity" "me" {}
data "aws_partition" "current" {}

data "aws_availability_zones" "up" {
  state = "available"
  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

locals {
  azs   = slice(data.aws_availability_zones.up.names, 0, 3)
  nodes = { for i in [1, 2, 3] : tostring(i) => local.azs[i - 1] }
}

# ---------------------------------------------------------------- network
resource "aws_vpc" "this" {
  cidr_block           = "10.56.0.0/16"
  enable_dns_hostnames = true
  tags                 = { Name = var.name }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = var.name }
}

resource "aws_subnet" "node" {
  for_each                = local.nodes
  vpc_id                  = aws_vpc.this.id
  availability_zone       = each.value
  cidr_block              = "10.56.${each.key}.0/24"
  map_public_ip_on_launch = true
  tags                    = { Name = "${var.name}-${each.value}" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }
  tags = { Name = var.name }
}

resource "aws_route_table_association" "node" {
  for_each       = aws_subnet.node
  subnet_id      = each.value.id
  route_table_id = aws_route_table.public.id
}

resource "aws_security_group" "node" {
  name        = "${var.name}-node"
  description = "Sentinel nodes: API and Raft between the nodes and from the operator, SSH from the operator"
  vpc_id      = aws_vpc.this.id
  tags        = { Name = "${var.name}-node" }
}

resource "aws_vpc_security_group_ingress_rule" "api_from_nodes" {
  security_group_id            = aws_security_group.node.id
  referenced_security_group_id = aws_security_group.node.id
  ip_protocol                  = "tcp"
  from_port                    = var.api_port
  to_port                      = var.api_port
  description                  = "Raft and forwarded requests between the nodes"
}

resource "aws_vpc_security_group_ingress_rule" "api_from_operator" {
  security_group_id = aws_security_group.node.id
  cidr_ipv4         = var.operator_cidr
  ip_protocol       = "tcp"
  from_port         = var.api_port
  to_port           = var.api_port
  description       = "sentinel-cli from the operator"
}

resource "aws_vpc_security_group_ingress_rule" "ssh_from_operator" {
  security_group_id = aws_security_group.node.id
  cidr_ipv4         = var.operator_cidr
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  description       = "SSH from the operator"
}

resource "aws_vpc_security_group_egress_rule" "all" {
  security_group_id = aws_security_group.node.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
  description       = "The release download, KMS, package updates"
}

# ---------------------------------------------------------------- KMS key and the nodes' role
resource "aws_iam_role" "node" {
  name = "${var.name}-node"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_instance_profile" "node" {
  name = "${var.name}-node"
  role = aws_iam_role.node.name
}

# The nodes may encrypt and decrypt with this key, and only with Sentinel's
# encryption context: nothing else, and no other key.
resource "aws_iam_role_policy" "kms" {
  name = "sentinel-auto-unseal"
  role = aws_iam_role.node.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["kms:Encrypt", "kms:Decrypt"]
      Resource = aws_kms_key.unseal.arn
      Condition = {
        StringEquals = { "kms:EncryptionContext:sentinel-purpose" = "root-key" }
      }
    }]
  })
}

resource "aws_kms_key" "unseal" {
  description             = "${var.name}: Sentinel auto-unseal"
  deletion_window_in_days = 7
  enable_key_rotation     = true
  # The account keeps control of the key (without this statement nobody could
  # manage it); the nodes' role gets its two actions through the IAM policy.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AccountAdministers"
      Effect    = "Allow"
      Principal = { AWS = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.me.account_id}:root" }
      Action    = "kms:*"
      Resource  = "*"
    }]
  })
}

resource "aws_kms_alias" "unseal" {
  name          = "alias/${var.name}-unseal"
  target_key_id = aws_kms_key.unseal.key_id
}

# ---------------------------------------------------------------- instances
data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"] # Canonical
  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
  filter {
    name   = "architecture"
    values = ["x86_64"]
  }
}

resource "aws_key_pair" "operator" {
  key_name   = "${var.name}-operator"
  public_key = var.ssh_public_key
}

resource "aws_instance" "node" {
  for_each               = local.nodes
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.node[each.key].id
  vpc_security_group_ids = [aws_security_group.node.id]
  iam_instance_profile   = aws_iam_instance_profile.node.name
  key_name               = aws_key_pair.operator.key_name

  # IMDSv2 only, one hop: the node's own credentials path, and nothing in a
  # container on the host could reach it.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_size = 16
    volume_type = "gp3"
    encrypted   = true
  }

  user_data = templatefile("${path.module}/user-data.sh.tpl", {
    release_tag = var.release_tag
    repository  = var.repository
  })
  user_data_replace_on_change = true

  # A newer Ubuntu image must not replace running nodes on a later apply.
  lifecycle {
    ignore_changes = [ami]
  }

  tags = { Name = "${var.name}-node${each.key}", SentinelNode = each.key }
}
