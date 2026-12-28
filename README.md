# terraform-aws-ecr

[![Need Help?](https://img.shields.io/badge/Need%20Help%3F-Contact%20Us-0066CC)](https://infrahouse.com/contact)
[![Docs](https://img.shields.io/badge/docs-github.io-blue)](https://infrahouse.github.io/terraform-aws-ecr/)
[![Registry](https://img.shields.io/badge/Terraform-Registry-purple?logo=terraform)](https://registry.terraform.io/modules/infrahouse/ecr/aws/latest)
[![Release](https://img.shields.io/github/release/infrahouse/terraform-aws-ecr.svg)](https://github.com/infrahouse/terraform-aws-ecr/releases/latest)
[![AWS ECR](https://img.shields.io/badge/AWS-ECR-orange?logo=amazonaws)](https://aws.amazon.com/ecr/)
[![Security](https://img.shields.io/github/actions/workflow/status/infrahouse/terraform-aws-ecr/vuln-scanner-pr.yml?label=Security)](https://github.com/infrahouse/terraform-aws-ecr/actions/workflows/vuln-scanner-pr.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Creates an AWS ECR repository with configurable lifecycle policies
for automatic image expiration, including support for rollback
candidate retention.

## Why This Module?

A repository takes a few lines of Terraform. A lifecycle policy that
never expires an image something still runs takes more care: ECR
applies the rules by priority, a rule can't expire an image that a
higher-priority rule selects but still counts it, and some
combinations of rules ECR refuses only at apply. The module writes the
policy from a few inputs, in an order that protects what runs:

- **Rollback candidates.** The images your deployments tagged
  `deployed-at-*` get rules of their own, ahead of the tagged-image
  rules, so the last N deployments stay however old they are and
  however many images CI pushes after them.
- **Retained tags.** Each tag in `retain_tags` gets a rule at the first
  priorities that keeps the one image carrying it. The image a
  scheduled task pins can't be expired by any other rule, even once it
  was deployed and carries a `deployed-at-*` tag.
- **The rule order, computed.** Retained tags first, then rollback
  candidates, then tagged images, then untagged ones. Add a retained
  tag, and the other rules move down without renumbering.
- **Vulnerable image cleanup.** Amazon Inspector reports
  vulnerabilities in every image it monitors, used or not. An opt-in
  daily Lambda deletes the vulnerable images that nothing protects. It
  keeps the retained images and the rollback candidates the lifecycle
  policy keeps, what ECS and Lambda run, what ran recently, what was
  pushed recently, and anything whose use it can't judge. It runs dry
  until you turn deletion on, and fails closed.

The module creates the repository and its lifecycle policy, and the
cleanup when it is on. It sets no repository policy, replication,
scanning or encryption options.

## Features

- ECR repository with configurable lifecycle policies
- Count-based and age-based expiry for tagged and untagged images
- Rollback candidate retention: protect deployed images from
  being pruned by lifecycle policies
- Retained tags: protect images that something pins by tag, such as a
  scheduled task's image, from every other rule
- Vulnerable image cleanup: an opt-in scheduled job that deletes the
  images Amazon Inspector reports vulnerable and that nothing protects
- Two rules for the cleanup, each opt-in: don't wait for builds that a
  newer deployment passed over, and archive the vulnerable rollback
  candidates once their fix is deployed
- Rollback candidates, retained tags and the cleanup are opt-in

## Quick Start

```hcl
module "foo_ecr" {
    source  = "registry.infrahouse.com/infrahouse/ecr/aws"
    version = "1.2.0"

    repo_name             = "test_repo"
    environment           = "development"
    service_name          = "foo"
    expire_days_tagged    = 365
    tag_prefix_list       = ["v"]
    expire_count_untagged = 5
}
```

## Lifecycle Policy

The module supports up to six lifecycle rules, each activated by
setting the corresponding variable, plus one rule per retained tag,
and one for ECR's archive when the cleanup
[archives images](#two-rules-that-clear-old-images-sooner).
Each defaults to `null` (disabled), or `[]` for `retain_tags`, but at
least one must be set: with no rule, `terraform plan` fails.

### Regular image expiry

| Variable | What it does |
|----------|--------------|
| `expire_count_tagged` | Keep at most N tagged images (by count) |
| `expire_days_tagged` | Expire tagged images older than N days |
| `expire_count_untagged` | Keep at most N untagged images (by count) |
| `expire_days_untagged` | Expire untagged images older than N days |

When using `expire_count_tagged` or `expire_days_tagged`, you must
also set `tag_prefix_list` or `tag_pattern_list` to specify which
tagged images the rule applies to. With more than one value in the
list, ECR selects only the images that have a matching tag for every
value.

Set one input of each pair: `expire_count_tagged` or
`expire_days_tagged`, `expire_count_untagged` or
`expire_days_untagged`, `tag_prefix_list` or `tag_pattern_list`. ECR
refuses a policy with both, at `terraform apply`.

### Rollback candidate retention

Rollback candidates are images that were successfully deployed to
an ECS service. After a successful deployment, the ECS module tags
the image with a prefix (default `deployed-at-`), e.g.,
`deployed-at-2026-03-13T17-30-00Z`. The ECR module can then apply
separate, typically more generous, retention rules to these images.

| Variable | What it does |
|----------|--------------|
| `rollback_candidate_tag_prefix` | Tag prefix for rollback candidates (default: `deployed-at-`) |
| `rollback_candidate_retain_count` | Keep at most N rollback candidates |
| `rollback_candidate_retain_days` | Keep rollback candidates for N days |

Set one of the two: they are rules on the same tag prefix, and ECR
refuses a policy with both, at `terraform apply`. Prefer the count:
the days rule goes by push time, so a service that hasn't deployed for
N days loses every rollback candidate, the image that runs among them.

### Retained tags

`retain_tags` lists image tags whose ACTIVE images are never expired. Use
it for an image that something runs by tag outside the ECS service's
deployments, such as the image a scheduled or one-off task's task
definition pins: the rollback candidate rules don't protect it, since
it isn't the one deployed, and once it was deployed it carries a
`deployed-at-*` tag, so they expire it after enough newer deployments.

```hcl
module "my_service_ecr" {
    source  = "registry.infrahouse.com/infrahouse/ecr/aws"
    version = "1.2.0"

    repo_name    = "my-service-repo"
    environment  = "production"
    service_name = "my-service"

    rollback_candidate_retain_count = 3
    expire_count_tagged             = 30
    tag_pattern_list                = ["*"]

    # The image the migrator task runs, pinned by its git SHA.
    retain_tags = [var.migrator_image_tag]
}
```

Each tag gets a rule of its own, at the highest priorities (1, 2, …),
that selects the one image carrying the tag and keeps it. ECR never
lets a lower-priority rule expire an image a higher-priority rule
selects, so neither the rollback candidate rules nor the tagged-image
rules can expire it; every other rule keeps its order after them. The
protection follows the tag: retain another tag, and the old one's
image falls to the other rules again.

A retained image that is also a rollback candidate still counts toward
`rollback_candidate_retain_count`, as ECR counts every image a rule's
filter matches. While it is among the newest rollback candidates, it
takes one of those places.

Tags are exact: no wildcards. `retain_tags` defaults to `[]`, which
leaves the policy as it was.

### How rules interact — example

Suppose your CI builds an image on every commit to `main` and tags
it with the git SHA. You deploy some of those images to ECS, and
after a successful deployment, the ECS module adds a
`deployed-at-<timestamp>` tag.

```hcl
module "my_service_ecr" {
    source  = "registry.infrahouse.com/infrahouse/ecr/aws"
    version = "1.2.0"

    repo_name    = "my-service-repo"
    environment  = "production"
    service_name = "my-service"

    # Keep the 3 most recent CI-built images
    expire_count_tagged = 3
    tag_prefix_list     = ["v"]

    # Keep the 5 most recent rollback candidates
    rollback_candidate_retain_count = 5

    # Clean up untagged images after 7 days
    expire_days_untagged = 7
}
```

With this configuration, your ECR repo might look like:

```
IMAGE    TAGS                               AGE   RESULT
img-A    v-abc1234, deployed-at-...T17-00Z  1d    kept: rollback candidate (1 of 5)
img-F    v-pqr1234                          2d    kept: expire_count_tagged (2 of 3)
img-B    v-def5678, deployed-at-...T09-00Z  4d    kept: rollback candidate (2 of 5)
img-G    v-stu5678                          6d    EXPIRED by expire_count_tagged
img-H    v-vwx9012                          9d    EXPIRED by expire_count_tagged
img-I    v-yza3456                          12d   EXPIRED by expire_count_tagged
img-C    v-ghi9012, deployed-at-...T12-00Z  13d   kept: rollback candidate (3 of 5)
img-D    v-jkl3456, deployed-at-...T08-00Z  27d   kept: rollback candidate (4 of 5)
img-E    v-mno7890, deployed-at-...T14-00Z  53d   kept: rollback candidate (5 of 5)
         <untagged manifests>               <7d   kept until expire_days_untagged
```

ECR's lifecycle policy preview gives the same result for these images.

Note that deployed images carry **both** their original CI tag
(`v-*`) and the rollback candidate tag (`deployed-at-*`). An image is
expired by one rule at most, and a rule can't expire an image whose
tags match a higher-priority rule's filter. Rollback candidate rules
have higher priority than general tagged rules, so a deployed image is
protected by the rollback rule even if the general tagged rule would
expire it.

A rule still counts the images that higher-priority rules select. The
tagged rule's prefix, `v`, matches the deployed images too, so `img-A`
and `img-B` take two of its three places: only one image without a
`deployed-at-*` tag, `img-F`, stays. Size `expire_count_tagged` for the
CI images you want plus the rollback candidates among the newest.

The key insight: rollback candidates are retained by rules of their
own. Even if a service hasn't been deployed in months, its last 5
successful deployment images are preserved — preventing the kind of
outage where an old but still-active image gets pruned.

### Security note: mutable image tags

This module does **not** set ECR tag immutability, so tags are
mutable, ECR's default. A principal with `ecr:PutImage` permission can
move a tag to another image, or add a `deployed-at-*` tag to any
image, and so make a malicious image look like a known-good
deployment or a rollback candidate. Immutable tags would stop the
first, not the second: ECR still accepts a new tag on an existing
image, which is also how rollback candidates get their tag. Mitigate
this by restricting `ecr:PutImage` to CI and the deployment Lambda
role.

## Vulnerable image cleanup

Amazon Inspector reports a vulnerability in every image it still
monitors, used or not. A repository that keeps an image per commit
carries one report per old image long after a fixed image runs, until
the lifecycle policy expires it. The cleanup is a scheduled Lambda that
deletes those images sooner.

It is off by default, and creates nothing until
`vulnerable_image_cleanup_enabled` is true. Turned on, it runs dry until
`vulnerable_image_cleanup_dry_run` is false.

```hcl
module "my_service_ecr" {
    source  = "registry.infrahouse.com/infrahouse/ecr/aws"
    version = "1.2.0"

    repo_name    = "my-service-repo"
    environment  = "production"
    service_name = "my-service"

    rollback_candidate_retain_count = 3
    expire_count_tagged             = 30
    tag_pattern_list                = ["*"]
    retain_tags                     = [var.migrator_image_tag, var.docker_image_tag]

    vulnerable_image_cleanup_enabled      = true
    vulnerable_image_cleanup_alarm_emails = ["ops@example.com"]
    # Delete only once the dry runs' logs show the right images:
    # vulnerable_image_cleanup_dry_run = false
}
```

### What it deletes

An image that Inspector reports vulnerable, with an ACTIVE finding at or
above `vulnerable_image_cleanup_min_severity` (default `HIGH`) that has a
fix available, when nothing protects it. An image index is deleted with
the manifests it references, its platform images and its attestation,
and counts as one image.

### What it keeps

An image is protected, and kept, when any of these hold:

- It carries a tag in `retain_tags`.
- It is a rollback candidate the lifecycle policy keeps: the newest
  `rollback_candidate_retain_count` images with a tag that starts with
  `rollback_candidate_tag_prefix`, counting retained images, or those
  pushed within `rollback_candidate_retain_days`. Only while
  `vulnerable_image_cleanup_protect_rollback_candidates` is true (the
  default), and only when one of the two is set, as the lifecycle policy
  has no rollback candidate rule otherwise.
- It is in use. ECS or Lambda runs it: a running ECS task, an ECS
  service's deployment (the digest its revision resolved, or its task
  definition), or a version of a Lambda function names one of its
  digests, or one of its tags in this repository. Or Inspector counts something that runs it (`inUseCount`),
  or saw it in use within `vulnerable_image_cleanup_soak_days` (default
  2, `lastInUseAt`). Or ECR recorded a pull of its platform image, or of
  a single-manifest image, within the soak (`lastRecordedPullTime`).
- It was pushed within `vulnerable_image_cleanup_min_age_days` (default
  7), so an image waiting for its pin isn't deleted.
- It was restored from ECR's archive within the same number of days: a
  restore doesn't change its push time.
- It isn't ACTIVE: it is archived, or being restored. The job never
  deletes or archives it, and logs that it keeps it.
- An index in the archive may reference it, and the job can't or may
  not finish archiving it (`in_archived_index`). ECR doesn't say what an
  archived index references, and refuses to delete what it does. This
  holds for a manifest that no ACTIVE index references, pushed no later
  than an archived index; the log line names the indexes, and what to
  do.
- The job can't tell whether it is in use. That is a platform image, or
  a single-manifest image, that nothing in ECS or Lambda runs, that
  Inspector gives no in-use data on, that ECR recorded a pull of before
  the soak, when the job's view isn't complete: the repository's or the
  registry's policy lets someone outside the account pull, and a
  long-running task there that pulled it then may still run it, or an
  ECS service shows no revision to say what its tag resolved to. Or one that Inspector gives only
  part of its in-use data on. Or one that Inspector gives no in-use data
  on, that ECR has no pull record of, and that was pushed before
  2022-03-03: AWS released ECR's pull time on 2022-03-02, so such an
  image may have been pulled without a record.

A reason that holds for any manifest of an index protects the whole
index, and an index that is kept keeps every manifest it references:
when two indexes share a platform image and one is kept, the other is
deleted and the shared image stays.

### What it sees, and what it doesn't

What the job sees, in the repository's account and Region:

- Inspector's in-use data;
- ECR's pull record;
- ECS's running tasks and services: every cluster's running tasks; the
  digests every service's revisions resolved its tags to, those its
  current deployment replaces or rolls back to included; and the task
  definitions of its PRIMARY and ACTIVE deployments and task sets. So a
  service scaled to zero, mid-deployment or rolling back is seen;
- Lambda's versions: every version of every container image function,
  not only `$LATEST`, as a rollback to a version runs its image.

What it doesn't see:

- EKS;
- Docker run directly on EC2;
- an ECS task started by a schedule or by hand, outside a service: the
  job sees it only while it runs;
- CodeBuild and App Runner;
- other Regions;
- anything else in the account that pulls from ECR, such as AWS Batch
  or SageMaker.

What to do about it: put any tag such a thing pins in `retain_tags`.

Other accounts: the job detects them through the repository's and the
registry's policies, and keeps pulled images. When either lets anyone
outside the account pull from this repository (another account, `*`, an
organization, `NotPrincipal`, or a service other than Lambda acting for
this account's functions), the view isn't complete, and an image ECR
recorded a pull of is kept, however old the pull. Something outside the
account that pulls with a role of this account looks like this account
to the policies: put the tags it pins in `retain_tags` too.

### How it judges use

First from what ECS and Lambda run. A digest protects the whole image,
whichever manifest it names: a running task's (the index's when the
image is one), a service revision's, a task definition's, or a function
version's. ECS resolves a deployment's tags to digests when it starts
the deployment's first task, and starts every later task of it from
those digests, though a tag has moved since (version consistency, on by
default): the job reads them from the service's revisions. A tag
protects the image that carries it in this repository, for a deployment
that has started no task yet, a container with version consistency off,
or a CodeDeploy or external deployment, which start what the tag names.
A service under ECS's controller that shows no revision, whose task
definition names this repository by tag, makes the view incomplete.
Lambda runs the digest it resolved when the version was deployed, so a
function's tag counts only when Lambda gives no digest.

Otherwise from Inspector's in-use data, `inUseCount` and `lastInUseAt`,
when Inspector gives it. Inspector leaves both out for an image it has
never seen in use, and some accounts get them for no image at all.

Otherwise from ECR's pull record. A container runtime pulls an image to
run it, and ECR records the pull on the platform image it fetched:

- Never pulled: none of its platform images (or, for a single-manifest
  image, the manifest) was ever pulled, so it was never run, here or in
  another account, which pulls from this repository too. Not in use, for
  an image pushed from 2022-03-03; an older one is kept, as above.
- Pulled within the soak: in use.
- Pulled before the soak, and the view is complete: nothing in ECS or
  Lambda runs it, and no one outside the account may pull it. Not in
  use.
- Pulled before the soak, and the view isn't complete: unknown, and
  kept.

One answer isn't enough to delete. After a first pull shows, ECR's
answers flap for about five minutes: one read shows the pull, the next
may not. So before it deletes, or in a dry run logs, the job reads again
the pull records of every candidate's platform images, 13 times, 10
seconds apart, and then the running ECS tasks, to catch a task that
started during the run. Last it lists the whole repository once more, for
a tag, a restore, an archive or a push that came meanwhile. If a read
shows a newer pull, a task that runs an image, or such a change, it
judges again with it, which only ever keeps more. Each run logs a
`"recheck"` line with what it read again, the pulls it found, the
candidates it dropped and the images it hadn't seen before (`late`). The
summary counts the pulls (`pulled_on_recheck`) and the dropped candidates
(`dropped_on_recheck`).

Inspector's scans record no pull. The job's own reads record one on
what they read with BatchGetImage: every index, and any manifest whose
media type ECR doesn't give. Such a manifest then looks pulled, and is
kept.

Which pulls count: a fetch of a platform image or a single manifest.
An index's own pull time doesn't count: the job reads every index each
run, and ECR records that read as a pull. An attestation's doesn't
either: a pull that fetches the attestation, as `docker pull` may,
fetches the platform image too, whose pull counts, and a tool such as a
scanner may fetch the attestation alone. A client that
already has the platform image, such as a host that ran
the image before, may fetch only the index; the pull that brought the
platform image to it is on record, and keeps the image within the soak.

What ECR's pull record doesn't show, so put every tag something pins in
`retain_tags` rather than rely on a pull:

- A first pull within the last day. ECR refreshes the pull time "at
  least once every 24 hours", so an old image deployed for the first
  time within the last day, say for a rollback, may not show its pull
  yet. In the test account a pull showed within a minute, and then
  flapped for about five minutes; a run in that minute doesn't see it.
- A pull from elsewhere. ECR records a pull on the image in the
  repository that served it: a replica in another Region or account, or
  the same image pulled from another repository and cached on a host,
  runs without a pull recorded here.
- A pull by a principal in the registry's pull-time update exclusions.

When the job can't judge, it deletes nothing: an API error, throttling
that outlasts the retries, or a page or manifest it can't read fails the
run before any deletion, the reads of the policies, ECS and
Lambda included, and the Lambda's alarm emails
`vulnerable_image_cleanup_alarm_emails`.

### Two rules that clear old images sooner

After a fix is deployed, the vulnerable images it replaced stay:
rollback candidates until later deployments push them out, other builds
for `vulnerable_image_cleanup_min_age_days`. Inspector keeps reporting
them. Two rules, each off by default, clear them two to three days after
the deployment: the soak, and the wait for the next daily run.

**`enable_vulnerable_image_cleanup_min_age_newer_only = true`.** The least age
protects only an image pushed after the newest image that is in use or
retained. An older one was passed over: it is protected for one day from
its push. Every other protection stays.

**`enable_vulnerable_image_cleanup_archive_superseded = true`.** A rollback
candidate that the cleanup would keep is archived, not deleted, when it
has a finding, at or above the least severity and with a fix, that no
image in use or retained has: then its fix is deployed. The replaced
image counts as in use through its soak, and so do its findings. An image
with any other protection is kept: a retained one, one in use, or a
recent one (a candidate younger than the least age waits for it, unless
the first rule is on too).

When the job doesn't know all the findings of the images in use or
retained, it archives no candidate in that run, and the summary's
`not_superseded_because` says why: no image is in use or retained, the
use of an ACTIVE image is unknown (also of one pushed during the run),
Inspector hasn't scanned one or gives no vulnerability id for a finding
on it, a finding doesn't name its image, ECR doesn't list one of its
manifests, or one is itself in the archive.

Inspector reports a new vulnerability image by image. A run in between,
when a candidate has it and the image in use not yet, takes it for a
fixed one, and archives a candidate too soon. The cap limits how many,
and an archived image can be restored.

An archived image:

- can't be pulled until it is restored, which takes 18 to 25 minutes;
- has no open findings: Inspector closes them within minutes;
- is deleted by the lifecycle policy after
  `vulnerable_image_cleanup_archive_retain_days` (default 90, the least
  ECR takes), **whoever archived it, and with a tag in `retain_tags`
  too**. That rule exists only while the second rule is on;
- is billed for 90 days, also when it is deleted before.

To turn the rules on, set them while the cleanup runs dry, and read both
kinds of lines: `would_archive`, with the image's digests, its tags, and
in `fixed_vulnerabilities` the findings that no image in use or retained
has; and `would_delete`, which the first rule adds to. Turning the dry
run off turns both on. When the first name only images you can do without
for half an hour, and the second only images you can do without for good,
set `vulnerable_image_cleanup_dry_run = false`.

With the second rule on, a run reads every finding on the images in use
or retained, and every published version of a container image function is
in use. So the function may run for 900 seconds then, the most Lambda
allows, and not 300.

#### Turn the second rule off

Set `enable_vulnerable_image_cleanup_archive_superseded = false`. The
lifecycle rule for the archive goes with it, so archived images stay
until someone deletes them. The cleanup runs on beside them.

**Don't turn it off by going back to version 1.1.1 or older.** Their
cleanup can't read an index in the archive, nor an archived image whose
type ECR doesn't give: every run fails, and nothing is deleted, until
none is left there. Turn the rule off first, and then restore or delete
each of them. Something may still need a part of one, so follow
[Troubleshooting](https://infrahouse.github.io/terraform-aws-ecr/troubleshooting/#go-back-to-111-or-older).

#### Restore an archived image

ECR restores the manifests first, then the index, and refuses any other
order: every manifest the index references must be ACTIVE. The image's
`archived` line in the log has them: in `digests`, the index first, and
in `kept_for_another_index`, those another index needed then. A later run
may have archived the second kind with that other index, so look up the
status of every one, by digest, before each step:

- `ARCHIVED`: restore it;
- `ACTIVATING`: it is on its way back, so only wait for it;
- `ACTIVE`: it needs nothing;
- not in the answer: it was deleted. Stop there, as nothing brings it
  back: push the same image again from a registry that still has it, or
  build that version again.

```bash
REPOSITORY=my-service
aws ecr describe-images --repository-name "$REPOSITORY" --filter tagStatus=ANY,imageStatus=ANY \
    --query 'imageDetails[?contains(`["sha256:<index>","sha256:<manifest>"]`,imageDigest)].[imageDigest,imageStatus]' \
    --output text
# Every manifest that is ARCHIVED, but the index: the platform image and the attestation.
aws ecr update-image-storage-class --repository-name "$REPOSITORY" \
    --image-id imageDigest=sha256:<manifest> --target-storage-class STANDARD
# Look again until every manifest is ACTIVE, 9 to 16 minutes. Then the index, if ARCHIVED, which takes as long again.
aws ecr update-image-storage-class --repository-name "$REPOSITORY" \
    --image-id imageDigest=sha256:<index> --target-storage-class STANDARD
```

The restored image keeps its tags and its push time. So:

- the cleanup protects it for `vulnerable_image_cleanup_min_age_days`
  from the restore (`restored`), whichever rule is on. After that it is
  archived again if its fix is still deployed and it isn't in use;
- **the lifecycle policy doesn't protect it.** It ranks the image by its
  push time, and deletes it at its next run, within a day, when it isn't
  among the newest rollback candidates and no tag in `retain_tags` names
  it. Put its tag in `retain_tags` before you restore it.

The job leaves a restore alone at every step, also one that stopped
halfway, and also when an ACTIVE index shares the restored manifest.

### Dry run, and turning deletion on

In a dry run the function logs what it would delete or archive and does
neither; its role has no `ecr:BatchDeleteImage` and no
`ecr:UpdateImageStorageClass` at all. Each run logs, as JSON:

- one line per image deleted or archived, or that would be (`"action":
  "deleted"`, `"archived"`, `"would_delete"` or `"would_archive"`), with
  its digests, tags, push time, last use and
  pull, how its use was judged (`use_judged_by`: `ecs`, `lambda`,
  `inspector`, `ecr_pull_record` or `unknown`; and `never_pulled`), what
  in ECS and Lambda runs it (`in_use_by`: the cluster and service, or
  the task, or the function and version), and the CVE ids; for an
  archive, `fixed_vulnerabilities` too. One that was gone when the job
  got to it is `"already_deleted"`, and doesn't count;
- one line per vulnerable image kept, with the same facts and its
  `reasons`, one per image in the archive, with its `status`, and one
  per image the cap leaves for a later run (`"left_by_cap"`);
- one summary line: images seen, vulnerable, protected by each reason,
  vulnerable images judged never pulled (`judged_never_pulled`), the
  images each source shows in use, of every image seen
  (`images_in_use_by`: `ecs`, `lambda`, `inspector`, `ecr_pull_record`),
  the view (`view`: whether it was `complete`, why not, as in
  `"repository policy allows account 111122223333"`, and the clusters,
  running tasks, services, service revisions, task definitions and
  function versions it read), deleted, archived, left by the cap, and
  the rollback candidates whose fix is deployed (`superseded`), or why
  that isn't known (`not_superseded_because`).

If a deletion fails part way, say ECR refuses a manifest or throttles
past the retries, the run logs one `"delete_failed"` line naming the
image, the digests ECR did delete (`deleted_digests`) and the error, and
then fails, so the alarm fires with the trail in the log. A failed
archive logs `"archive_failed"` with `archived_digests` the same way. The
next run archives the image that has findings, if only the index was
archived. An attestation has none and stays ACTIVE:
[Troubleshooting](https://infrahouse.github.io/terraform-aws-ecr/troubleshooting/#an-archive-failed-part-way)
says how to archive it.

Read the dry runs' lines in the function's log group, those of the
archive and those of the deletion. When they name
only images you can do without, set `vulnerable_image_cleanup_dry_run =
false`. Each run then deletes and archives at most
`vulnerable_image_cleanup_max_deletions` images together (default 10),
the oldest first; the schedule is `vulnerable_image_cleanup_schedule`
(default daily).

**A deletion can't be undone.** An image a service still needs and that
nothing protects is gone: that service's next task can't start. Put every
tag an environment pins, such as a scheduled task's image or a
production pin, in `retain_tags`.

### What it needs

- Inspector's ECR scanning, in the repository's account and Region.
- One alarm email at least, in `vulnerable_image_cleanup_alarm_emails`:
  AWS sends each address a confirmation to accept.
- Where Terraform runs: `python3`, `pip3`, the AWS CLI and `jq`.
  terraform-aws-lambda-monitored builds the function's package there.

The function's role reads ECR, Inspector, ECS and Lambda in the
repository's account and Region, and deletes from this repository only
when deletion is on. It may change an image's storage class, in this
repository, only when deletion and the second rule are on.
[Architecture](https://infrahouse.github.io/terraform-aws-ecr/architecture/)
lists every permission.

## Documentation

The full documentation is on [GitHub Pages](https://infrahouse.github.io/terraform-aws-ecr/):

- [Getting Started](https://infrahouse.github.io/terraform-aws-ecr/getting-started/): prerequisites and a first
  deployment
- [Architecture](https://infrahouse.github.io/terraform-aws-ecr/architecture/): the repository, how ECR applies the
  lifecycle rules, and the cleanup, with diagrams
- [Configuration](https://infrahouse.github.io/terraform-aws-ecr/configuration/): every input, and when to change it
- [Examples](https://infrahouse.github.io/terraform-aws-ecr/examples/): common uses
- [Troubleshooting](https://infrahouse.github.io/terraform-aws-ecr/troubleshooting/): errors at plan and apply, and
  what the cleanup's logs say
- [Changelog](https://infrahouse.github.io/terraform-aws-ecr/changelog/)

## Terraform and Provider Versions

- Terraform 1.9 or later, below 2.0
- AWS provider 6.0 or later, below 7.0
- The `null` and `time` providers

The vulnerable image cleanup runs as
[terraform-aws-lambda-monitored](https://github.com/infrahouse/terraform-aws-lambda-monitored),
which needs this floor: its S3 bucket comes from
[terraform-aws-s3-bucket](https://github.com/infrahouse/terraform-aws-s3-bucket),
which needs AWS provider 6.0. Terraform installs a module's providers
whether the module is used or not, so the floor applies to every caller,
with the cleanup on or off: a caller on AWS provider 5 upgrades to 6
before taking this release. Earlier releases of this module needed
Terraform 1.5 and AWS provider 5.11.

<!-- BEGIN_TF_DOCS -->

## Requirements

| Name | Version |
|------|---------|
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | ~> 1.9 |
| <a name="requirement_aws"></a> [aws](#requirement\_aws) | >= 6.0, < 7.0 |
| <a name="requirement_null"></a> [null](#requirement\_null) | ~> 3.0 |
| <a name="requirement_time"></a> [time](#requirement\_time) | ~> 0.9 |

## Providers

| Name | Version |
|------|---------|
| <a name="provider_aws"></a> [aws](#provider\_aws) | >= 6.0, < 7.0 |

## Modules

| Name | Source | Version |
|------|--------|---------|
| <a name="module_vulnerable_image_cleanup"></a> [vulnerable\_image\_cleanup](#module\_vulnerable\_image\_cleanup) | registry.infrahouse.com/infrahouse/lambda-monitored/aws | 2.2.1 |

## Resources

| Name | Type |
|------|------|
| [aws_cloudwatch_event_rule.vulnerable_image_cleanup](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudwatch_event_rule) | resource |
| [aws_cloudwatch_event_target.vulnerable_image_cleanup](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudwatch_event_target) | resource |
| [aws_ecr_lifecycle_policy.repo](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ecr_lifecycle_policy) | resource |
| [aws_ecr_repository.repo](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ecr_repository) | resource |
| [aws_iam_policy.vulnerable_image_cleanup](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_policy) | resource |
| [aws_lambda_permission.vulnerable_image_cleanup](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/lambda_permission) | resource |
| [aws_ecr_lifecycle_policy_document.repo](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/ecr_lifecycle_policy_document) | data source |
| [aws_iam_policy_document.vulnerable_image_cleanup](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/iam_policy_document) | data source |

## Inputs

| Name | Description | Type | Default | Required |
|------|-------------|------|---------|:--------:|
| <a name="input_enable_vulnerable_image_cleanup_archive_superseded"></a> [enable\_vulnerable\_image\_cleanup\_archive\_superseded](#input\_enable\_vulnerable\_image\_cleanup\_archive\_superseded) | Archives a rollback candidate once its fix is deployed: when it has a finding, at or above<br/>vulnerable\_image\_cleanup\_min\_severity with a fix available, that no image in use or retained has. The image<br/>a deployment replaced is in use through its soak, and so are its findings. When the use or the findings of an<br/>image that may count aren't known, no candidate is archived in that run: the summary's not\_superseded\_because<br/>says why.<br/>An archived image can't be pulled until it is restored, in 18 to 25 minutes, and Inspector closes its<br/>findings. Turned on, the lifecycle policy deletes every image in the archive after<br/>vulnerable\_image\_cleanup\_archive\_retain\_days, whoever archived it, retained tag or not.<br/>It archives the candidates the lifecycle policy keeps (rollback\_candidate\_retain\_count,<br/>rollback\_candidate\_retain\_days), and what an archive that stopped halfway left: a vulnerable manifest that no<br/>ACTIVE index references and an archived one may. Any other vulnerable image that nothing protects is deleted,<br/>as before.<br/>A dry run logs what it would archive, and what it would delete: read both, as turning the dry run off turns<br/>both on. Needs vulnerable\_image\_cleanup\_enabled; off by default. | `bool` | `false` | no |
| <a name="input_enable_vulnerable_image_cleanup_min_age_newer_only"></a> [enable\_vulnerable\_image\_cleanup\_min\_age\_newer\_only](#input\_enable\_vulnerable\_image\_cleanup\_min\_age\_newer\_only) | The least age protects only an image pushed after the newest image that is in use or retained. An older one<br/>was passed over: it is protected for one day from its push, as ECR can take a day to show a first pull.<br/>Every other protection stays. With no image in use or retained, the least age protects as if this were false.<br/>Off by default. | `bool` | `false` | no |
| <a name="input_environment"></a> [environment](#input\_environment) | Name of environment. | `string` | n/a | yes |
| <a name="input_expire_count_tagged"></a> [expire\_count\_tagged](#input\_expire\_count\_tagged) | Keep no more tagged images than this. | `number` | `null` | no |
| <a name="input_expire_count_untagged"></a> [expire\_count\_untagged](#input\_expire\_count\_untagged) | Keep no more untagged images than this. You can only specify `expire_days_untagged` or `expire_count_untagged`. | `number` | `null` | no |
| <a name="input_expire_days_tagged"></a> [expire\_days\_tagged](#input\_expire\_days\_tagged) | The amount of days after which a tagged image is deleted from the repository. | `number` | `null` | no |
| <a name="input_expire_days_untagged"></a> [expire\_days\_untagged](#input\_expire\_days\_untagged) | The amount of days after which an untagged image is deleted from the repository. You can only specify `expire_days_untagged` or `expire_count_untagged`. | `number` | `null` | no |
| <a name="input_force_delete"></a> [force\_delete](#input\_force\_delete) | If true, will delete the repository even if it contains images. | `bool` | `false` | no |
| <a name="input_repo_name"></a> [repo\_name](#input\_repo\_name) | Name of the repository. | `string` | n/a | yes |
| <a name="input_retain_tags"></a> [retain\_tags](#input\_retain\_tags) | Image tags whose ACTIVE images the lifecycle policy never expires: for an image<br/>that something runs by tag outside the ECS service's deployments, such as<br/>the image a scheduled or one-off task pins. Each tag gets a rule of its<br/>own, at the highest priorities, that selects the one image carrying it, so<br/>no lower rule can expire that image: not the rollback candidate rules,<br/>even if the image was deployed once and carries a rollback candidate tag,<br/>nor the tagged-image rules. Exact tags, without wildcards.<br/><br/>The protection follows the tag: retain another tag, and the image of the<br/>old one falls to the other rules again. A retained image that is also a<br/>rollback candidate still counts toward rollback\_candidate\_retain\_count,<br/>so it takes one of those places while it is among the newest.<br/><br/>It doesn't reach into ECR's archive. The vulnerable image cleanup never<br/>archives a retained image, but with<br/>enable\_vulnerable\_image\_cleanup\_archive\_superseded the lifecycle policy<br/>deletes every image that is in the archive, whatever its tag, after<br/>vulnerable\_image\_cleanup\_archive\_retain\_days. | `list(string)` | `[]` | no |
| <a name="input_rollback_candidate_retain_count"></a> [rollback\_candidate\_retain\_count](#input\_rollback\_candidate\_retain\_count) | Maximum number of rollback candidate images to keep. Only images<br/>tagged with the rollback\_candidate\_tag\_prefix are affected.<br/>Set to null (default) to disable count-based rollback candidate<br/>expiry.<br/><br/>When both rollback\_candidate\_retain\_count and<br/>rollback\_candidate\_retain\_days are set, each image is expired by<br/>at most one rule — the count-based rule (higher priority) takes<br/>precedence. For example, retain\_count=5 and retain\_days=90 means:<br/>keep the 5 most recent, AND expire any beyond that which are also<br/>older than 90 days.<br/>See: https://docs.aws.amazon.com/AmazonECR/latest/userguide/LifecyclePolicies.html | `number` | `null` | no |
| <a name="input_rollback_candidate_retain_days"></a> [rollback\_candidate\_retain\_days](#input\_rollback\_candidate\_retain\_days) | Number of days to keep rollback candidate images. Only images<br/>tagged with the rollback\_candidate\_tag\_prefix are affected.<br/>Set to null (default) to disable age-based rollback candidate<br/>expiry.<br/><br/>This rule has lower priority than rollback\_candidate\_retain\_count.<br/>ECR lifecycle rules are evaluated simultaneously but each image<br/>is expired by at most one rule, with higher-priority rules taking<br/>precedence.<br/>See: https://docs.aws.amazon.com/AmazonECR/latest/userguide/LifecyclePolicies.html | `number` | `null` | no |
| <a name="input_rollback_candidate_tag_prefix"></a> [rollback\_candidate\_tag\_prefix](#input\_rollback\_candidate\_tag\_prefix) | Tag prefix identifying rollback candidate images. Images tagged<br/>with this prefix (e.g., "deployed-at-2026-03-13T17-30-00Z") are<br/>treated as rollback candidates with separate retention rules.<br/>Used by the ECS module to tag images after successful deployment. | `string` | `"deployed-at-"` | no |
| <a name="input_service_name"></a> [service\_name](#input\_service\_name) | Service name. | `string` | n/a | yes |
| <a name="input_tag_pattern_list"></a> [tag\_pattern\_list](#input\_tag\_pattern\_list) | List of tag wildcard patterns for tagged image lifecycle rules.<br/>Only tagged images matching at least one pattern will be expired.<br/>Supports wildcards, e.g. ["v*", "prod-*"] matches "v1.0", "prod-abc".<br/>At least one of tag\_pattern\_list or tag\_prefix\_list is required<br/>when expire\_days\_tagged or expire\_count\_tagged is set. | `list(string)` | `null` | no |
| <a name="input_tag_prefix_list"></a> [tag\_prefix\_list](#input\_tag\_prefix\_list) | List of tag prefixes for tagged image lifecycle rules.<br/>Only tagged images whose tag starts with one of these prefixes<br/>will be expired, e.g. ["v", "release-"] matches "v1.0", "release-2026".<br/>At least one of tag\_pattern\_list or tag\_prefix\_list is required<br/>when expire\_days\_tagged or expire\_count\_tagged is set. | `list(string)` | `null` | no |
| <a name="input_vulnerable_image_cleanup_alarm_emails"></a> [vulnerable\_image\_cleanup\_alarm\_emails](#input\_vulnerable\_image\_cleanup\_alarm\_emails) | Email addresses that get the cleanup Lambda's alarms, through terraform-aws-lambda-monitored. Required<br/>when the cleanup is on: a failed run alarms. AWS sends each address a confirmation email to accept. | `list(string)` | `[]` | no |
| <a name="input_vulnerable_image_cleanup_archive_retain_days"></a> [vulnerable\_image\_cleanup\_archive\_retain\_days](#input\_vulnerable\_image\_cleanup\_archive\_retain\_days) | With enable\_vulnerable\_image\_cleanup\_archive\_superseded, the lifecycle policy deletes an image this many days after<br/>it was archived. From 90 to 2147483647, what ECR takes; ECR bills an archived image for 90 days in any case. | `number` | `90` | no |
| <a name="input_vulnerable_image_cleanup_dry_run"></a> [vulnerable\_image\_cleanup\_dry\_run](#input\_vulnerable\_image\_cleanup\_dry\_run) | The cleanup only logs what it would delete or archive, and its role has neither ecr:BatchDeleteImage nor<br/>ecr:UpdateImageStorageClass. Set to false to delete, and with enable\_vulnerable\_image\_cleanup\_archive\_superseded, to<br/>archive: a deletion can't be undone. | `bool` | `true` | no |
| <a name="input_vulnerable_image_cleanup_enabled"></a> [vulnerable\_image\_cleanup\_enabled](#input\_vulnerable\_image\_cleanup\_enabled) | Turns on the vulnerable image cleanup: a scheduled Lambda that deletes the images Amazon Inspector<br/>reports vulnerable, at or above vulnerable\_image\_cleanup\_min\_severity with a fix available, that nothing<br/>protects. An image is protected when it carries a tag in retain\_tags, is a rollback candidate the<br/>lifecycle policy keeps, is in use or was within the soak, was pushed, or restored from ECR's archive,<br/>within the least age, or when the job can't tell whether it is in use. It judges use from what ECS<br/>(running tasks, services' deployments) and Lambda (every function version) run in the repository's<br/>account and Region, from Inspector's in-use data and, without it, from ECR's pull record: an image<br/>pushed from 2022-03-03 whose platform images ECR never recorded a pull of was never run, so it isn't in<br/>use; an older one without a pull record is kept. One last pulled before the soak that nothing in ECS or<br/>Lambda runs isn't in use when neither the repository's nor the registry's policy lets anyone outside<br/>the account pull, and is kept otherwise. It doesn't see EKS, Docker run on EC2, an ECS task outside a<br/>service unless it is running, CodeBuild, App Runner, AWS Batch, SageMaker or other Regions, and ECR<br/>refreshes the pull time at least once every 24 hours: put every tag something pins in retain\_tags. An<br/>image index is deleted with the manifests it references.<br/>Turned on, it runs dry until vulnerable\_image\_cleanup\_dry\_run is false. A deletion can't be undone.<br/>Off by default: false creates nothing. | `bool` | `false` | no |
| <a name="input_vulnerable_image_cleanup_max_deletions"></a> [vulnerable\_image\_cleanup\_max\_deletions](#input\_vulnerable\_image\_cleanup\_max\_deletions) | The most images the cleanup deletes and archives in a run: an archived image counts like a deleted one. An<br/>image index with the manifests it references counts as one image. The oldest go first; the rest wait for the<br/>next run. | `number` | `10` | no |
| <a name="input_vulnerable_image_cleanup_min_age_days"></a> [vulnerable\_image\_cleanup\_min\_age\_days](#input\_vulnerable\_image\_cleanup\_min\_age\_days) | An image pushed within this many days is protected, so an image waiting for its pin isn't deleted. So is one<br/>restored from ECR's archive within this many days: its push time doesn't change.<br/>enable\_vulnerable\_image\_cleanup\_min\_age\_newer\_only shortens the first, not the second. | `number` | `7` | no |
| <a name="input_vulnerable_image_cleanup_min_severity"></a> [vulnerable\_image\_cleanup\_min\_severity](#input\_vulnerable\_image\_cleanup\_min\_severity) | The least Inspector severity that makes an image vulnerable: CRITICAL, HIGH, MEDIUM or LOW. Only ACTIVE<br/>findings with a fix available count. | `string` | `"HIGH"` | no |
| <a name="input_vulnerable_image_cleanup_protect_rollback_candidates"></a> [vulnerable\_image\_cleanup\_protect\_rollback\_candidates](#input\_vulnerable\_image\_cleanup\_protect\_rollback\_candidates) | Protects the rollback candidates the lifecycle policy keeps (rollback\_candidate\_retain\_count and<br/>rollback\_candidate\_retain\_days) even when they are vulnerable, so a rollback can go to them until they<br/>rotate out, or until enable\_vulnerable\_image\_cleanup\_archive\_superseded archives them. Set to false to<br/>delete a vulnerable rollback candidate once nothing else protects it, so a rollback can only go to an<br/>image without such findings. | `bool` | `true` | no |
| <a name="input_vulnerable_image_cleanup_schedule"></a> [vulnerable\_image\_cleanup\_schedule](#input\_vulnerable\_image\_cleanup\_schedule) | When the cleanup runs: an EventBridge schedule expression, rate(...) or cron(...).<br/>See https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-scheduled-rule-pattern.html | `string` | `"rate(1 day)"` | no |
| <a name="input_vulnerable_image_cleanup_soak_days"></a> [vulnerable\_image\_cleanup\_soak\_days](#input\_vulnerable\_image\_cleanup\_soak\_days) | An image in use, or used within this many days by Inspector's lastInUseAt, is protected, and so is one whose<br/>platform image or single manifest ECR's lastRecordedPullTime says was pulled within this many days. Without<br/>Inspector's in-use data, one pulled earlier that nothing in ECS or Lambda runs isn't in use when neither the<br/>repository's nor the registry's policy lets anyone outside the account pull; otherwise it is kept, as a task in<br/>another account that pulled it then may still run it. One never pulled was never run, and isn't in use. An<br/>index's own pull time doesn't count, as ECR records the job's own read of each index as a pull. ECR refreshes<br/>the pull time at least once every 24 hours, so a first pull within the last day may not show yet: put a tag<br/>something pins in retain\_tags rather than rely on a pull. | `number` | `2` | no |

## Outputs

| Name | Description |
|------|-------------|
| <a name="output_repository_arn"></a> [repository\_arn](#output\_repository\_arn) | ECR repository ARN. |
| <a name="output_repository_url"></a> [repository\_url](#output\_repository\_url) | ECR repository URL. |
| <a name="output_vulnerable_image_cleanup_function_arn"></a> [vulnerable\_image\_cleanup\_function\_arn](#output\_vulnerable\_image\_cleanup\_function\_arn) | ARN of the vulnerable image cleanup's Lambda function; null when the cleanup is off. |
| <a name="output_vulnerable_image_cleanup_function_name"></a> [vulnerable\_image\_cleanup\_function\_name](#output\_vulnerable\_image\_cleanup\_function\_name) | Name of the vulnerable image cleanup's Lambda function; null when the cleanup is off. |
<!-- END_TF_DOCS -->

## Examples

- [examples/basic](examples/basic): a repository whose tagged releases expire after a year, and that keeps the 5
  newest untagged images
- [examples/rollback-and-retained-tags](examples/rollback-and-retained-tags): rollback candidates kept for an ECS
  service, and an image a task pins kept by its tag
- [examples/vulnerable-image-cleanup](examples/vulnerable-image-cleanup): the vulnerable image cleanup turned on, in
  dry run, with how to turn deletion on

Each is a complete root module, and the test suite runs `terraform init` and `terraform validate` on each against this
checkout. The [Examples](https://infrahouse.github.io/terraform-aws-ecr/examples/) page explains them.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache 2.0](LICENSE)
