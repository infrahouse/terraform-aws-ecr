output "repository_arn" {
  description = "ARN of the test repository."
  value       = module.ecr.repository_arn
}

output "repository_url" {
  description = "URL of the test repository, without a tag."
  value       = module.ecr.repository_url
}

output "function_name" {
  description = "Name of the cleanup's function."
  value       = module.ecr.vulnerable_image_cleanup_function_name
}
