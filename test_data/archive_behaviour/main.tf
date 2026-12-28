# The rollback rule keeps both images the test pushes, so the policy deletes neither while the test runs. The test
# previews the rule with a lower count.
module "ecr" {
  source       = "../../"
  repo_name    = "test-archive-${var.suffix}"
  environment  = "development"
  service_name = "foo"
  force_delete = true

  rollback_candidate_retain_count = 2
}
