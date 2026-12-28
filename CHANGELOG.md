# Changelog

All notable changes to this project will be documented in this file.

## [1.2.0] - 2026-12-28

### Bug Fixes

- An archived image of unknown use doesn't stop the rule that archives
- Act only on what every read of the repository agrees on
- Supersede nothing while an image that may count isn't known
- Count late indexes as possible holders, and findings without details
- Bound the days in the archive, and give rule 2 more time

### Documentation

- The two rules, the archive, and how to restore an image
- Correct what the archive does to retention, restores and failed archives
- Look up every digest's status before a restore
- Say when an image pushed during the run blocks the archive
- Indexes the last look shows first, and findings that name no image
- How to go back from the rule that archives, and a run that times out
- What a run that timed out may have changed, and safe steps back to 1.1.1
- Wrap a line at 120 characters
- Tell an archive that stopped from a restore before finishing it
- Quote the message for the days in the archive as it is now

### Features

- Archive superseded rollback candidates, and keep to the archive's rules
- Inputs for the cleanup's two rules, and the lifecycle rule for the archive

### Refactor

- Name the two rules' inputs enable_*, as the coding standard asks

### Testing

- Add a root module for the archive behaviour test
- Record what ECR's archive does to an image
- Accept either of Docker's words for an archived image
- Describe the archive root's inputs and outputs
- Bound the Docker commands and the wait for findings
- Require each finding to close, and put the scenario in classes
- Check again that the archive test's repository is gone
- Give the wait for the same findings one bound
- Expect Docker's refusal only from the pull
- Show what the archive scenario's asserts compared
- Say what ECR answered when it isn't the expected shape
- Quote outside text in the log
- The deployed function archives a real rollback candidate
- Ignore what a run of the archive's end-to-end test leaves
- Check with Inspector that the candidate has a finding the retained image lacks
- Wait for the registry to refuse an archived image
- Check that a finding's resource id is the image's ARN
- Check the function's timeout, and delete an archived index by hand
- Check that a run logs its reads again before its first write
- Document the helper that stops a run

## [1.1.1] - 2026-11-24

### Bug Fixes

- Describe each ECS service's revisions on their own
- Describe each ECS service's deployment on its own too

### Documentation

- Each service's deployment and revisions are described on their own

### Testing

- A second ECS service in the cleanup's dry-run test

## [1.1.0] - 2026-11-24

### Documentation

- What the cleanup sees, and what it doesn't
- Resolved digests, the registry policy, and what else isn't seen

### Features

- Judge use by what ECS and Lambda run, and the repository policy
- Let the cleanup's role read ECS, Lambda and the repository policy
- Keep the digest an ECS deployment resolved, and read the registry policy

### Testing

- The dry run reads ECS and Lambda, and sees another account

## [1.0.2] - 2026-11-24

### Documentation

- README's Why This Module and Examples, and fix what disagreed with ECR
- Add the basic, rollback-and-retained-tags and vulnerable-image-cleanup examples
- GitHub Pages: getting started, architecture, configuration, examples, troubleshooting
- Quote lambda-monitored's errors for a missing build tool
- README's version floor after Documentation, and what the cleanup keeps
- Review fixes: what the cleanup keeps, the soak, S3, the alarm label

### Testing

- Validate the examples, and check every version pin follows the release

## [1.0.1] - 2026-11-24

### Bug Fixes

- Judge an image ECR never recorded a pull of as not in use
- Read images judged never pulled again before deleting them

### Documentation

- The cleanup judges use from ECR's pull record too
- State the never-pulled rule's conditions, the pull time's date, and the job's reads
- The reads again before deleting, ECR's flapping answers, and attestation pulls

### Testing

- Judge use from Inspector's real coverage and ECR's real pull record
- An ECR model without lastRecordedPullTime fails the run before any call
- Wait for ECR's answers to agree on a pull before counting on it

## [1.0.0] - 2026-11-23

### Bug Fixes

- Require AWS provider 6.0, which the cleanup's S3 bucket needs
- Pin boto3 ~= 1.41 for the tests, whose stubs need its models
- Log what ECR deleted when a deletion fails part way

### Documentation

- The vulnerable image cleanup, and the new Terraform floor
- Say which pulls protect an image, and fix the cleanup example's version

### Features

- Vulnerable image cleanup's Lambda code, with unit tests
- Opt-in vulnerable image cleanup, off by default and dry when on

### Styling

- Keep the e2e test's base image reference within 120 characters

### Testing

- Integration tests of the vulnerable image cleanup
- Say any BatchGetImage of an index records a pull, not only the function's

## [0.8.0] - 2026-10-12

### Bug Fixes

- Pre-commit hook permissions

### Features

- Retain_tags, images no other lifecycle rule can expire

## [0.7.0] - 2026-03-18

### Bug Fixes

- Add retain_days validation and use ternary in precondition

### Features

- Add validation for rollback_candidate_retain_count >= 2
- Validate tag_prefix_list/tag_pattern_list required for tagged expiry

### Miscellaneous Tasks

- Bump pip/setuptools versions and fix test formatting

## [0.6.1] - 2026-03-13

## [0.6.0] - 2026-03-13

### Features

- Add rollback candidate lifecycle rules for deployed images ([#22](https://github.com/infrahouse/terraform-aws-ecr/issues/22))

### Miscellaneous Tasks

- Update dependency python to 3.14 ([#16](https://github.com/infrahouse/terraform-aws-ecr/issues/16))
- Update CHANGELOG for 0.6.0
- Bump version to 0.6.0

## [0.5.0] - 2025-09-24

### Bug Fixes

- Pin depdendency versions ([#13](https://github.com/infrahouse/terraform-aws-ecr/issues/13))

## [0.1.0] - 2025-01-29

<!-- generated by git-cliff -->
