# What the module plans for the vulnerable image cleanup's two rules. tests/test_vulnerable_image_cleanup_plan.py runs
# it on a copy of the module, without AWS: the repository's attributes are made up, the function's module isn't
# planned, and the provider writes the policy documents by itself. The role's is read in the apply, as the repository is
# new: the runs check its statements, which the plan has.
#
# The test puts a made-up account id in place of ACCOUNT_ID.

provider "aws" {
  region                      = "us-west-2"
  access_key                  = "none"
  secret_key                  = "none"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
}

override_resource {
  target          = aws_ecr_repository.repo
  override_during = plan
  values = {
    arn         = "arn:aws:ecr:us-west-2:ACCOUNT_ID:repository/test"
    registry_id = "ACCOUNT_ID"
  }
}

override_module {
  target = module.vulnerable_image_cleanup
  outputs = {
    lambda_function_name = "test"
    lambda_function_arn  = "arn:aws:lambda:us-west-2:ACCOUNT_ID:function:test"
  }
}

variables {
  repo_name    = "test"
  environment  = "development"
  service_name = "foo"
  retain_tags  = ["pinned"]

  rollback_candidate_retain_count       = 3
  vulnerable_image_cleanup_enabled      = true
  vulnerable_image_cleanup_dry_run      = false
  vulnerable_image_cleanup_alarm_emails = ["devnull@infrahouse.com"]
}

run "both_rules_off" {
  command = plan

  assert {
    condition     = local.lifecycle_policy == data.aws_ecr_lifecycle_policy_document.repo.json
    error_message = "The lifecycle policy isn't the document's own JSON: ${local.lifecycle_policy}"
  }
  assert {
    condition = !strcontains(
      jsonencode(data.aws_iam_policy_document.vulnerable_image_cleanup[0].statement), "UpdateImageStorageClass"
    )
    error_message = "The role may archive."
  }
  assert {
    condition     = local.cleanup_timeout == 300
    error_message = "The function's timeout is ${local.cleanup_timeout} s."
  }
}

run "rule_1_alone_changes_no_policy" {
  command = plan

  variables {
    enable_vulnerable_image_cleanup_min_age_newer_only = true
  }

  assert {
    condition     = local.lifecycle_policy == data.aws_ecr_lifecycle_policy_document.repo.json
    error_message = "The lifecycle policy isn't the document's own JSON: ${local.lifecycle_policy}"
  }
  assert {
    condition = !strcontains(
      jsonencode(data.aws_iam_policy_document.vulnerable_image_cleanup[0].statement), "UpdateImageStorageClass"
    )
    error_message = "The role may archive."
  }
  assert {
    condition     = local.cleanup_timeout == 300
    error_message = "The function's timeout is ${local.cleanup_timeout} s."
  }
}

run "rule_2" {
  command = plan

  variables {
    enable_vulnerable_image_cleanup_archive_superseded = true
  }

  # The module's own rules, unchanged, and after them the archive's.
  assert {
    condition = (
      slice(jsondecode(local.lifecycle_policy).rules, 0, 2)
      == jsondecode(data.aws_ecr_lifecycle_policy_document.repo.json).rules
    )
    error_message = "The module's rules changed: ${local.lifecycle_policy}"
  }
  assert {
    condition = [for rule in slice(jsondecode(local.lifecycle_policy).rules, 2, 3) : jsonencode(rule)] == [
      jsonencode({
        rulePriority = 8
        description  = "Delete images 90 days after they were archived."
        selection = {
          tagStatus    = "any"
          storageClass = "archive"
          countType    = "sinceImageTransitioned"
          countUnit    = "days"
          countNumber  = 90
        }
        action = { type = "expire" }
      })
    ]
    error_message = "Not the archive's rule: ${local.lifecycle_policy}"
  }
  # One action, on this repository.
  assert {
    condition = [
      for statement in data.aws_iam_policy_document.vulnerable_image_cleanup[0].statement :
      join(" ", concat(
        [statement.effect == null ? "Allow" : statement.effect],
        tolist(statement.actions),
        tolist(statement.resources),
      ))
      if strcontains(jsonencode(statement), "UpdateImageStorageClass")
    ] == ["Allow ecr:UpdateImageStorageClass arn:aws:ecr:us-west-2:ACCOUNT_ID:repository/test"]
    error_message = "Not the one action on this repository."
  }
  assert {
    condition     = local.cleanup_timeout == 900
    error_message = "The function's timeout is ${local.cleanup_timeout} s."
  }
}

run "rule_2_in_a_dry_run" {
  command = plan

  variables {
    enable_vulnerable_image_cleanup_archive_superseded = true
    vulnerable_image_cleanup_dry_run                   = true
  }

  assert {
    condition     = strcontains(local.lifecycle_policy, "sinceImageTransitioned")
    error_message = "No rule for the archive: ${local.lifecycle_policy}"
  }
  assert {
    condition = !anytrue([
      for action in ["UpdateImageStorageClass", "BatchDeleteImage"] :
      strcontains(jsonencode(data.aws_iam_policy_document.vulnerable_image_cleanup[0].statement), action)
    ])
    error_message = "A dry run may archive or delete."
  }
  assert {
    condition     = local.cleanup_timeout == 900
    error_message = "The function's timeout is ${local.cleanup_timeout} s."
  }
}

run "rule_2_with_120_days_in_the_archive" {
  command = plan

  variables {
    retain_tags                                        = []
    enable_vulnerable_image_cleanup_archive_superseded = true
    vulnerable_image_cleanup_archive_retain_days       = 120
  }

  assert {
    condition = [
      for rule in jsondecode(local.lifecycle_policy).rules : [rule.rulePriority, rule.selection.countNumber]
    ] == [[1, 3], [7, 120]]
    error_message = "Not the archive's rule with 120 days, after the rollback candidates': ${local.lifecycle_policy}"
  }
}

run "rule_2_without_the_cleanup" {
  command = plan

  variables {
    vulnerable_image_cleanup_enabled                   = false
    enable_vulnerable_image_cleanup_archive_superseded = true
  }

  assert {
    condition     = local.lifecycle_policy == data.aws_ecr_lifecycle_policy_document.repo.json
    error_message = "Nothing archives, and yet: ${local.lifecycle_policy}"
  }
  assert {
    condition     = local.cleanup_timeout == 300
    error_message = "The function's timeout is ${local.cleanup_timeout} s."
  }
}

run "the_most_days_ecr_takes_in_the_archive" {
  command = plan

  variables {
    enable_vulnerable_image_cleanup_archive_superseded = true
    vulnerable_image_cleanup_archive_retain_days       = 2147483647
  }

  assert {
    condition     = strcontains(local.lifecycle_policy, "\"countNumber\":2147483647,")
    error_message = "Not the archive's rule with 2147483647 days: ${local.lifecycle_policy}"
  }
}

run "more_days_than_ecr_takes_in_the_archive" {
  command = plan

  variables {
    enable_vulnerable_image_cleanup_archive_superseded = true
    vulnerable_image_cleanup_archive_retain_days       = 2147483648
  }
  expect_failures = [var.vulnerable_image_cleanup_archive_retain_days]
}

run "fewer_than_90_days_in_the_archive" {
  command = plan

  variables {
    enable_vulnerable_image_cleanup_archive_superseded = true
    vulnerable_image_cleanup_archive_retain_days       = 89
  }
  expect_failures = [var.vulnerable_image_cleanup_archive_retain_days]
}

run "part_of_a_day_in_the_archive" {
  command = plan

  variables {
    vulnerable_image_cleanup_archive_retain_days = 90.5
  }
  expect_failures = [var.vulnerable_image_cleanup_archive_retain_days]
}

run "rule_2_on_candidates_the_cleanup_does_not_protect" {
  command = plan

  variables {
    enable_vulnerable_image_cleanup_archive_superseded   = true
    vulnerable_image_cleanup_protect_rollback_candidates = false
  }
  expect_failures = [var.enable_vulnerable_image_cleanup_archive_superseded]
}
