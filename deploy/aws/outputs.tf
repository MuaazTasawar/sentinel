output "nodes" {
  description = "Per node: instance id, availability zone, public and private address."
  value = {
    for k, i in aws_instance.node : k => {
      id         = i.id
      az         = i.availability_zone
      public_ip  = i.public_ip
      private_ip = i.private_ip
    }
  }
}

output "kms_key_arn" {
  value = aws_kms_key.unseal.arn
}

output "kms_key_id" {
  value = aws_kms_key.unseal.key_id
}

output "region" {
  value = var.region
}

output "release_tag" {
  value = var.release_tag
}

output "api_port" {
  value = var.api_port
}
