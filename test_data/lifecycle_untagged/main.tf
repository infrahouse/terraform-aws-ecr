# The rule for untagged images keeps more than the test pushes, so the policy deletes nothing while the test runs. The
# test previews the rule with lower counts.
module "ecr" {
  source       = "../../"
  repo_name    = "test-lifecycle-untagged-${var.suffix}"
  environment  = "development"
  service_name = "foo"
  force_delete = true

  expire_count_untagged = 100
}
