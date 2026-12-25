variable "region" {
  description = "AWS region. It needs at least three availability zones."
  type        = string
  default     = "eu-north-1"
}

variable "name" {
  description = "Prefix for every resource, and the Project tag on each."
  type        = string
  default     = "sentinel-test"
}

variable "release_tag" {
  description = "The Sentinel release every node installs (its Linux archive, checked against the release's SHA256SUMS.txt)."
  type        = string
  default     = "v0.2.3"
}

variable "repository" {
  description = "GitHub repository the release is downloaded from."
  type        = string
  default     = "MuaazTasawar/sentinel"
}

variable "operator_cidr" {
  description = "The only address range allowed to reach the nodes' API and SSH, e.g. \"203.0.113.7/32\" (the operator's own public address)."
  type        = string
  validation {
    condition     = can(cidrhost(var.operator_cidr, 0)) && var.operator_cidr != "0.0.0.0/0"
    error_message = "operator_cidr must be a CIDR range, and not the whole internet."
  }
}

variable "ssh_public_key" {
  description = "OpenSSH public key (the line itself) for the ubuntu user."
  type        = string
}

variable "instance_type" {
  description = "x86-64 instance type (the release's Linux archive is x86_64)."
  type        = string
  default     = "t3.small"
}

variable "api_port" {
  description = "Port every node serves its API and the Raft traffic on."
  type        = number
  default     = 8443
}
