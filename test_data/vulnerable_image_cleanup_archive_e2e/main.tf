# The second rule on, outside a dry run. The rollback rule keeps both images the test pushes, so the lifecycle deletes
# neither while the test runs.
module "ecr" {
  source       = "../../"
  repo_name    = "test-cleanup-archive-${var.suffix}"
  environment  = "development"
  service_name = "foo"
  force_delete = true

  retain_tags                     = ["pinned"]
  rollback_candidate_retain_count = 2

  vulnerable_image_cleanup_enabled                   = true
  vulnerable_image_cleanup_dry_run                   = false
  enable_vulnerable_image_cleanup_archive_superseded = true
  vulnerable_image_cleanup_alarm_emails              = ["devnull@infrahouse.com"]
}
