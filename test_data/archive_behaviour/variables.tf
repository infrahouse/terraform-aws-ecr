variable "role_arn" {
  type        = string
  description = "ARN of the role the provider assumes. Null uses the caller's own credentials, as in CI."
  default     = null
}

variable "region" {
  type        = string
  description = "AWS Region of the test repository."
}

variable "suffix" {
  type        = string
  description = "Ends the repository's name, so that two runs at once don't share a repository."
}
