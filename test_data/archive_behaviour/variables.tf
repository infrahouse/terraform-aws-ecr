variable "role_arn" {
  default = null
}
variable "region" {
}
variable "suffix" {
  type        = string
  description = "Ends the repository's name, so that two runs at once don't share a repository."
}
