# Architecture

This page explains what the module creates and how it works: the repository, the lifecycle policy that expires its
images, and the opt-in job that deletes the images Amazon Inspector reports vulnerable.

## Overview

![Architecture](assets/architecture.png)

The module always creates the repository and its lifecycle policy. The vulnerable image cleanup, on the right, exists
only when `vulnerable_image_cleanup_enabled` is true. Off, the module creates nothing for it.

What the module doesn't create: the images (your CI pushes them), the `deployed-at-*` tags (the InfraHouse
[ECS module](https://github.com/infrahouse/terraform-aws-ecs) adds them after a successful deployment, when its
`enable_ecr_image_tagging` is true), and Amazon Inspector's scanning, which is configured for the registry, not the
repository.

## The Repository

`aws_ecr_repository` named `repo_name`, tagged with `environment`, `service` (from `service_name`),
`created_by_module` and `module_version`. `force_delete` lets Terraform destroy it while it still holds images.

The module sets no encryption or scanning options: ECR encrypts the repository with AES-256 by default.

The module doesn't set tag immutability, so tags are mutable, ECR's default. A principal allowed `ecr:PutImage` can
move a tag to another image, or add a `deployed-at-*` tag to any image, and so make a malicious image look like a
known-good deployment or a rollback candidate. Immutable tags would stop the first, not the second: ECR still accepts
a new tag on an existing image. Grant `ecr:PutImage` only to CI and to the deployment Lambda.

## The Lifecycle Policy

`policy.tf` builds the policy with `aws_ecr_lifecycle_policy_document`. Each lifecycle input that is set adds one rule,
and each tag in `retain_tags` adds one more. With `n` retained tags, the rules and their priorities are:

| Priority | Input | Selects | Expires |
|----------|-------|---------|---------|
| 1 … n | `retain_tags` | The one image with the tag | Nothing |
| n + 1 | `rollback_candidate_retain_count` | Rollback candidates | All but the newest N |
| n + 2 | `rollback_candidate_retain_days` | Rollback candidates | Those pushed over N days ago |
| n + 3 | `expire_count_tagged` | Tagged images that match the filter | All but the newest N |
| n + 4 | `expire_days_tagged` | Tagged images that match the filter | Those pushed over N days ago |
| n + 5 | `expire_count_untagged` | Untagged images | All but the newest N |
| n + 6 | `expire_days_untagged` | Untagged images | Those pushed over N days ago |
| n + 7 | `vulnerable_image_cleanup_archive_retain_days` | Archived images | Those archived over N days ago |

Each tag in `retain_tags` gets a rule of its own, which selects the one image that carries the tag and keeps it: one
image at most carries a tag. A rollback candidate is an image with a tag that starts with
`rollback_candidate_tag_prefix`. The tagged images' filter is `tag_prefix_list` or `tag_pattern_list`.

The last rule exists only when the cleanup archives images, so with the cleanup on and
`enable_vulnerable_image_cleanup_archive_superseded` true. The module adds it to the document's JSON, as
`aws_ecr_lifecycle_policy_document` writes such a rule only from AWS provider 6.29.0. ECR selects archived images with
this rule only, so nothing above it, a retained tag's rule included, holds one back.

A rule that is off leaves a gap in the priorities, which ECR allows. For example, `retain_tags = ["pinned-1",
"pinned-2"]`, `rollback_candidate_retain_count = 3`, `expire_days_tagged = 365` with `tag_prefix_list = ["v"]`, and
`expire_count_untagged = 5` give rules at priorities 1, 2, 3, 6 and 7.

ECR accepts only one rule per tag filter and one rule for untagged images. So of each pair, the count and the days,
set one: a policy with both is refused at `terraform apply` (see [Troubleshooting](troubleshooting.md)). The module
also needs at least one rule: with no lifecycle input set, `terraform plan` fails.

### How ECR Applies the Rules

ECR documents its [evaluation rules](https://docs.aws.amazon.com/AmazonECR/latest/userguide/LifecyclePolicies.html).
The ones that shape this module:

- ECR evaluates every rule, then applies them by priority, the lowest number first.
- An image is expired by one rule at most.
- A rule can't expire an image whose tags match a higher-priority rule's filter, even when that rule keeps it.
- A rule still counts the images that higher-priority rules select. They take places in its count; it just can't
  expire them.
- A count rule sorts its images by push time, newest first, and expires those after the first N.
- An image that an index (a multi-architecture manifest list) references isn't expired while the index is there.
- A rule selects images in the standard storage class, unless it names the archive: archived images are outside every
  rule but the last.
- ECR expires an image within 24 hours after it meets a rule's criteria.

### Rollback Candidates and Retained Tags

The retained tags take the first priorities so that no other rule can expire their images. The rollback candidate
rules come next, so that the tagged-image rules can't expire a deployed image either. Every rule after them still
counts those images.

An example, with these inputs:

```hcl
retain_tags                     = ["v-ghi9012"] # the image a migration task pins
rollback_candidate_retain_count = 3
expire_count_tagged             = 4
tag_prefix_list                 = ["v"]
```

The rules are: priority 1 keeps `v-ghi9012`, priority 2 keeps 3 rollback candidates, priority 4 keeps 4 images with a
tag that starts with `v`. In a repository with these images, newest first:

```
IMAGE  TAGS                         PUSHED   PRIORITY 1   PRIORITY 2          PRIORITY 4         RESULT
img-A  v-abc1234, deployed-at-...   1d ago               kept (1 of 3)       counted (1 of 4)   kept
img-F  v-pqr1234                    2d ago                                   kept (2 of 4)      kept
img-B  v-def5678, deployed-at-...   4d ago               kept (2 of 3)       counted (3 of 4)   kept
img-G  v-stu5678                    6d ago                                   kept (4 of 4)      kept
img-H  v-vwx9012                    9d ago                                   expires            expired, priority 4
img-C  v-jkl3456, deployed-at-...   13d ago              kept (3 of 3)       can't expire it    kept
img-D  v-mno7890, deployed-at-...   27d ago              expires             can't expire it    expired, priority 2
img-I  v-ghi9012                    40d ago  kept                            can't expire it    kept
```

ECR's lifecycle policy preview gives the same result for these images.

- `img-I` is the oldest, but priority 1 selects it, so no other rule can expire it.
- `img-C` is past the tagged-image rule's 4, but priority 2 selects it as a rollback candidate.
- `img-H` expires although only two images without a `deployed-at-` tag are newer: the rollback candidates `img-A` and
  `img-B` take two of the tagged-image rule's 4 places.

A retained image that is also a rollback candidate counts toward `rollback_candidate_retain_count` the same way: while
it is among the newest, it takes one of those places.

The protection follows the tag. When `retain_tags` lists another tag, the old tag's image falls to the other rules
again.

## The Vulnerable Image Cleanup

Amazon Inspector reports a vulnerability in every image it monitors, whether anything runs the image or not. A
repository that keeps an image per commit carries one report per old image until the lifecycle policy expires it. The
cleanup deletes those images sooner: the ones Inspector reports vulnerable and that nothing protects.

### What Terraform Creates

All in `vulnerable_image_cleanup.tf`, each with `count`, so none of it exists while the cleanup is off:

- **The function**, through
  [terraform-aws-lambda-monitored](https://github.com/infrahouse/terraform-aws-lambda-monitored) 2.2.1:
  `<repo_name>-<hash>-vuln-cleanup` (the repository's name made safe for Lambda, cut to 40 characters, and 6
  characters of its MD5), Python 3.12, 256 MB and a timeout of 300 seconds, or 900 with
  `enable_vulnerable_image_cleanup_archive_superseded`. Its code is the `vulnerable_image_cleanup/` directory, packaged
  where Terraform runs. lambda-monitored also creates an S3 bucket, through
  [terraform-aws-s3-bucket](https://github.com/infrahouse/terraform-aws-s3-bucket), that holds the package; the log
  group, `/aws/lambda/<function name>`, kept 365 days; an SNS topic that emails
  `vulnerable_image_cleanup_alarm_emails`; an alarm on any error, and one on throttling.
- **An IAM policy** for the function's role, read-only but for the delete and the archive:
    - `ecr:DescribeImages`, `ecr:BatchGetImage` and `ecr:GetRepositoryPolicy` on this repository;
    - `ecr:BatchDeleteImage` on this repository, only when `vulnerable_image_cleanup_dry_run` is false;
    - `ecr:UpdateImageStorageClass` on this repository, only when `vulnerable_image_cleanup_dry_run` is false and
      `enable_vulnerable_image_cleanup_archive_superseded` is true. The action restores images too: ECR has no
      condition key that allows only the archive;
    - `inspector2:ListFindings` and `inspector2:ListCoverage`, which take no resource ARN;
    - `ecr:GetRegistryPolicy`, which takes no resource ARN;
    - `ecs:ListClusters` and `ecs:DescribeTaskDefinition`, which take no resource ARN;
    - `ecs:ListTasks` and `ecs:ListServices` on `*`, held by the `ecs:cluster` key to the clusters of the
      repository's account and Region: ListServices names no resource type, and ListTasks names the container
      instance, which a cluster without instances has none of;
    - `ecs:DescribeTasks` on the tasks, and `ecs:DescribeServices` on the services, of the repository's account and
      Region;
    - `ecs:DescribeServiceDeployments` on the services and service deployments, and `ecs:DescribeServiceRevisions` on
      the services and service revisions, of the repository's account and Region: each action names both types;
    - `lambda:ListFunctions`, which takes no resource ARN, and `lambda:GetFunction` on the functions, and their
      versions, of the repository's account and Region.
- **An EventBridge rule** on `vulnerable_image_cleanup_schedule`, its target, and the permission that lets EventBridge
  invoke the function.

The module passes its inputs to the function as environment variables. The function reads ECR, Inspector, ECS and
Lambda in the repository's account and Region, taken from the repository's ARN.

### One Run

![One run of the vulnerable image cleanup](assets/cleanup-run.png)

1. **EventBridge invokes the function.** The event carries nothing the function reads.
2. **It reads.** First it checks that the packaged botocore models the fields it judges by (Inspector's `inUseCount`
   and `lastInUseAt`, ECR's `imageStatus`, `lastRecordedPullTime`, `lastArchivedAt` and `lastActivatedAt`, and those of
   ECS and Lambda that name what runs): botocore drops fields its model lacks. Then:
    - ECR's `DescribeImages`: every image, tagged or not, archived ones included;
    - ECR's `BatchGetImage`: the manifest of every ACTIVE index, and of any ACTIVE image whose media type ECR doesn't
      give, to know which manifests an index references. ECR returns no manifest of an archived image;
    - Inspector's `ListFindings`: the ACTIVE findings on this repository's images, at or above
      `vulnerable_image_cleanup_min_severity`, with a fix available;
    - Inspector's `ListCoverage`: each image's in-use data;
    - ECR's `GetRepositoryPolicy` and `GetRegistryPolicy`: whether anyone outside the account may pull from this
      repository. None is fine;
    - ECS's `ListClusters`, `ListTasks` and `DescribeTasks`: every cluster's running tasks, and each container's
      image and digest;
    - ECS's `ListServices`, `DescribeServices` and `DescribeTaskDefinition`: every service's PRIMARY and ACTIVE
      deployments and task sets, and the images their task definitions name, scaled to zero or not;
    - ECS's `DescribeServiceDeployments` and `DescribeServiceRevisions`: each service's current revisions, and its
      current deployment's target, the revisions it replaces and the one it rolls back to, with the digests each
      revision resolved its tags to;
    - Lambda's `ListFunctions` (every version) and `GetFunction`: the image each version of each container image
      function runs.

    The function checks each finding and coverage record again itself: its status, severity, fix, account and
    repository. Every page of every list is read.
3. **It decides.** An index and the manifests it references (its platform images and its attestation) are one image:
   judged, capped and deleted together. A vulnerable image that nothing protects is a candidate. With
   `enable_vulnerable_image_cleanup_archive_superseded`, the function also reads every finding of the images in use or
   retained, and a superseded rollback candidate is a candidate to archive. The candidates are ordered oldest first; the
   first `vulnerable_image_cleanup_max_deletions` are deleted or archived in this run and the rest are left for the
   next.
4. **It reads again** the pull records of every candidate's platform images, those the cap leaves included: 13
   reads, 10 seconds apart, about two minutes. For about five minutes after a first pull shows, ECR's
   `DescribeImages` answers flap: one read shows the pull time, the next may not. Then it reads the running ECS tasks
   again, to catch a task that started during the run, and last it lists the whole repository once more: a candidate, or
   an index in the archive, may have got a retained tag, or been archived, restored or deleted meanwhile. If a read
   shows a newer pull, a task that runs a candidate, or such a change, though a later read doesn't, the function judges
   again with it. What a read shows only adds protection: an image keeps every reason it had, and only a candidate of
   the first judgement can be one of the second, with the same action. So one round is enough. Before it archives, it
   also reads again the findings of the images in use or retained, as one answer of Inspector's may miss some. Dry runs
   read again too, and each run that does logs a `recheck` line.

    An image that this last list shows for the first time counts too. The function reads its manifest if it is an index,
    and leaves every manifest it references where it is. It is never deleted or archived itself. Nobody asked Inspector
    about it, so its use is unknown, unless ECS or Lambda runs it, and no rollback candidate is archived in that run.
    One that runs has the same effect, as its findings are unknown, but for a new index whose platform images were in
    use and scanned already. If it is an index in the archive, it may hold a manifest that the run was about to delete
    or archive: see [Archives and Restores That Stopped Halfway](#archives-and-restores-that-stopped-halfway). The
    `recheck` line lists these images in `late`.
5. **It acts.** In a dry run, it logs a `would_delete` or `would_archive` line per image and does neither. Otherwise it
   deletes or archives each image in order: the index alone first, then the manifests it referenced, level by level. A
   deletion leaves those that an index still in the repository references, an archive those that an ACTIVE index does.
   Every run logs a `kept` line per vulnerable image something protects and per image in the archive, a `left_by_cap`
   line per image the cap leaves, and a summary line.

An error fails the run, and the error alarm emails `vulnerable_image_cleanup_alarm_emails`. An error in steps 2 to 4
fails it before it deletes anything. See [Fail Closed](#fail-closed).

### What Protects an Image

A reason that holds for any manifest of an image protects the whole image, and an index that is kept keeps every
manifest it references. Each kept image's log line lists its reasons:

- **`retained_tag`**: it carries a tag in `retain_tags`.
- **`rollback_candidate`**: it is a rollback candidate the lifecycle policy keeps, while
  `vulnerable_image_cleanup_protect_rollback_candidates` is true (the default). The function applies the policy's
  rules: of the ACTIVE images with a tag that starts with `rollback_candidate_tag_prefix`, newest first and retained
  images counted, the first `rollback_candidate_retain_count`; or those pushed within
  `rollback_candidate_retain_days`. With neither set, the policy has no rollback candidate rule, and nothing is
  protected as one.
- **`in_use`**: ECS or Lambda runs it: a running task, a service's deployment (the digest its revision resolved, or
  its task definition), or a version of a container image function names one of its digests, or one of its tags in
  this repository. Or Inspector counts
  something that runs it (`inUseCount` above 0), or saw it in use within `vulnerable_image_cleanup_soak_days`
  (`lastInUseAt`). Or ECR recorded a pull of one of its platform images, or of a single-manifest image, within the
  soak (`lastRecordedPullTime`).
- **`in_use_unknown`**: the function can't tell whether it is in use. See [How It Judges Use](#how-it-judges-use). An
  image that ECR first listed during the run has it too, unless ECS or Lambda runs it.
- **`recent`**: it was pushed within `vulnerable_image_cleanup_min_age_days`, so an image waiting for its pin isn't
  deleted. `enable_vulnerable_image_cleanup_min_age_newer_only` narrows this: see
  [The Two Opt-In Rules](#the-two-opt-in-rules).
- **`restored`**: it was restored from the archive within `vulnerable_image_cleanup_min_age_days`. Its push time and its
  pull time are those from before the archive, so no other reason would say that someone just asked for it. One that ECR
  shows as archived once and ACTIVE now, without the time of its restore, stays `restored`: its age can't be counted.
- **`not_active`**: it isn't ACTIVE: it is archived, or being restored. The lifecycle's other rules select ACTIVE images
  only, too. Or a manifest of it was gone at the last look (`NOT_LISTED`).
- **`in_archived_index`**: an index in the archive may reference it, or a manifest of it that someone restored, and the
  function can't, or may not, archive it. See
  [Archives and Restores That Stopped Halfway](#archives-and-restores-that-stopped-halfway).

The other lifecycle rules protect nothing from the cleanup: an image the `expire_*` rules keep is deleted if it is
vulnerable and none of the reasons above holds.

When two indexes share a platform image and only one is kept, the other index is deleted and the shared image stays.

### How It Judges Use

**First, what ECS and Lambda run.** An image is in use when one of these names one of its digests, or one of its tags
in this repository:

- **a running ECS task**, in any cluster. ECS reports the digest it resolved, the index's when the image is one, and a
  container still pending names the image by its reference;
- **an ECS service's deployment**, scaled to zero, mid-deployment or rolling back. Under ECS's deployment controller,
  a deployment resolves each container's tag to a digest when it starts its first task, and starts every later task
  of it from that digest, though the tag has moved since (version consistency, on by default). Its service revision
  records the digest: the function reads the service's current revisions, and its current deployment's target, the
  revisions it replaces and the one it rolls back to. It also reads the task definitions of the PRIMARY and ACTIVE
  deployments and task sets: by digest, they protect that digest; by tag, the image with that tag, which is what a
  deployment that has started no task yet, a container with version consistency off, or a CodeDeploy or external
  deployment starts. A service under ECS's controller that shows no revision, whose task definition names this
  repository by tag with version consistency on, may run a digest the function can't see: the view isn't complete;
- **a version of a container image Lambda function**, every version and not only `$LATEST`, as a rollback to a version
  runs its image. Lambda runs the digest it resolved when the version was deployed (`ResolvedImageUri`).

Whichever manifest a digest names, it protects the whole image. A tag in another repository, account or Region, though
it is the same tag, protects nothing here. The log line says what runs it (`in_use_by`): the cluster and service, or
the task, or the function and version.

**Otherwise, per runnable manifest:** a platform image, or a single-manifest image. An index's own pull time doesn't
count: the function reads every index with `BatchGetImage` each run, and ECR records that read as a pull. An
attestation's doesn't either: a pull that fetches the attestation fetches the platform image too, and a tool such as a
scanner may fetch the attestation alone.

For each runnable manifest:

- **Every Inspector coverage record of it has both `inUseCount` and `lastInUseAt`:** judged by Inspector's in-use
  data.
- **Inspector gives part of its in-use data:** unknown.
- **Inspector gives none, and ECR recorded a pull within the soak:** in use.
- **Inspector gives none, ECR recorded a pull before the soak, and the view is complete:** not in use. Nothing in ECS
  or Lambda runs it, and no one outside the account may pull it.
- **Inspector gives none, ECR recorded a pull before the soak, and the view isn't complete:** unknown. A long-running
  task in another account that pulled it then may still run it.
- **Inspector gives none, ECR recorded no pull, and it was pushed on or after 2022-03-03:** never pulled, so never run,
  here or in another account: not in use.
- **Inspector gives none, ECR recorded no pull, and it was pushed before 2022-03-03:** unknown. AWS released ECR's
  pull time on 2022-03-02, so it may have been pulled without a record.

An image is `in_use_unknown` when any of its runnable manifests is unknown, and nothing in ECS or Lambda runs it.
Inspector leaves both in-use fields out for an image it has never seen in use, and some accounts get them for no image
at all; then the pull record decides.

**The view is complete** when every read of ECS, Lambda and the two policies finished (a read that fails fails the
run), every ECS service under ECS's controller that names this repository by tag shows a revision, and neither the
repository's nor the registry's policy lets anyone outside the account pull from this repository. A registry policy's
statement counts when its `Resource` may name this repository (a wildcard included), its `NotResource` doesn't, or it
names neither. A statement lets pull when it allows `ecr:BatchGetImage` or `ecr:GetDownloadUrlForLayer`, by name, by
a wildcard, or by a `NotAction` that leaves one out. Then any of these makes the view incomplete: another account;
`*`; `NotPrincipal`; a principal the function can't place in an account; an organization condition; a service other
than Lambda; Lambda without a condition that holds it to this account's functions (`aws:SourceArn` or
`aws:SourceAccount`, as the statement Lambda adds to a repository for its functions has). The summary's `view` says
whether it was complete, and why not.

What the function doesn't see:

- EKS;
- Docker run directly on EC2;
- an ECS task started by a schedule or by hand, outside a service: it sees one only while it runs;
- CodeBuild and App Runner;
- other Regions;
- anything else in the account that pulls from ECR, such as AWS Batch or SageMaker.

Nor something outside the account that pulls with a role of this account: the policies can't tell it from this
account.
Put any tag such a thing pins in `retain_tags`.

Inspector's scans record no pull. The function's own reads record one on what they read with `BatchGetImage`: every
index, and any manifest whose media type ECR doesn't give. Such a manifest then looks pulled, and is kept.

What ECR's pull record doesn't show, so every tag that something pins belongs in `retain_tags`:

- **A first pull within the last day.** ECR refreshes the pull time at least once every 24 hours, so an old image
  deployed for the first time today, for a rollback say, may not show its pull yet.
- **A pull from elsewhere.** ECR records a pull on the image in the repository that served it. A replica in another
  Region or account, or the same image pulled from another repository and cached on a host, runs without a pull
  recorded here.
- **A pull by a principal in the registry's pull-time update exclusions.**

### The Two Opt-In Rules

Both compare an image with the ones that are in use or retained: those with the reason `in_use` or `retained_tag`.

**`enable_vulnerable_image_cleanup_min_age_newer_only`** is about builds that were never deployed. An image pushed
before the newest image in use or retained was passed over, and `recent` protects it for one day from its push only: ECR
can take a day to show a first pull. An image pushed after it, or with it, keeps the whole least age. With no image in
use or retained, every image does.

**`enable_vulnerable_image_cleanup_archive_superseded`** is about rollback candidates. One is superseded when Inspector
reports a vulnerability on it, by the cleanup's severity and with a fix, that it reports on no image in use or retained,
whatever its severity or fix there. A superseded candidate that nothing else protects is archived. One whose
vulnerabilities the deployed image has too is kept: its fix isn't deployed. Vulnerabilities are compared by their id. A
finding without one still makes an image vulnerable, and the log shows its title or its ARN, but it never says that a
fix is deployed.

The image that a deployment replaced is in use through its soak, `vulnerable_image_cleanup_soak_days`. Until it ends,
that image and its vulnerabilities count as deployed, so neither it nor an older candidate with the same ones is
archived. Without Inspector's in-use data the soak counts from ECR's last recorded pull, so a task that ran for longer
than the soak without a new pull is out of it as soon as ECS and Lambda no longer name its image.

A vulnerability needs no age of its own. Inspector reports a new one image by image, though: a run in between, when a
candidate has it and the image in use not yet, takes it for a fixed one, and archives a candidate too soon. The findings
of the images in use are read twice, two minutes apart, which narrows this and doesn't close it. The cap limits how many
images it may touch, and a restore brings them back.

The rule fails closed. No candidate is superseded in a run when no image is in use or retained, when the use of any
ACTIVE image is unknown, or when the findings of an image in use or retained aren't all known: Inspector has no
coverage record of one of its platform images, its scan isn't `ACTIVE` with the reason `SUCCESSFUL`, a finding on it has
no vulnerability id, its index references a manifest that ECR's list of images doesn't have, or it came into use during
the run. Nor are they known when a finding that Inspector returned names no image, neither in its resource's details nor
by the image's ARN: it may be on any of them. Nor are they when a manifest of an image in use or retained isn't ACTIVE,
at first or at the last look, whatever Inspector's records still say: Inspector scans no image in the archive. The use
of an image pushed during the run is unknown, unless ECS or Lambda runs it. And no candidate is superseded whose own
index references a manifest that ECR doesn't list. The summary's `not_superseded_because` gives the first ten of these.

### The Archive

ECR archives an index first, and then what it references; it restores the manifests first, and then the index. It
refuses any other order, and nothing follows by itself. The function archives a platform image that two indexes share
only once both indexes are archived. The images with findings go last, so that an archive that stops leaves findings
that tell the next run.

The lifecycle policy deletes an image `vulnerable_image_cleanup_archive_retain_days` after it was archived.

A restored image is ACTIVE again, with its tags and its old push time. The cleanup protects it for the least age from
the restore. The lifecycle policy doesn't: it ranks the image by its push time, and deletes it at its next run unless it
is among the newest rollback candidates or a retained tag names it.
[Troubleshooting](troubleshooting.md#restore-an-archived-image) has the commands.

### Archives and Restores That Stopped Halfway

A run can stop after it archived an index, before it archived the manifests. Someone who restores an image makes the
same state: the manifests are ACTIVE, the index isn't. Inspector reports the platform image, ECR doesn't say which index
references it, and refuses to delete it.

So the function never deletes an ACTIVE manifest that no ACTIVE index references while an archived index pushed no
earlier may hold it. What it does with a vulnerable one that nothing else protects depends on who left it:

- **An archive that stopped.** The manifest was never restored, or was before the index was archived. With
  `enable_vulnerable_image_cleanup_archive_superseded` on, the run finishes the archive of the image with the findings.
  It reads the indexes' status again first, and leaves the manifest if one is on its way back. An index that only this
  last look shows counts like the others. An attestation has no findings, so it stays ACTIVE until
  [someone archives it](troubleshooting.md#an-archive-failed-part-way).
- **A restore, going on or left.** The manifest was restored after an index that may hold it was archived, or such an
  index is `ACTIVATING`. The function keeps it, for as long as it takes, as `in_archived_index`.
- **A restored manifest that an ACTIVE index shares.** Archiving that index's image would archive the manifest with it,
  and undo the restore. The function keeps the whole image as `in_archived_index`, unless the ACTIVE index was restored
  after the manifest: then the restore was its own.
- **Anything else** is kept as `in_archived_index` too: the rule is off, an index that may hold it is in use or
  retained, or the run was about to delete the manifest when the last look first showed such an index. The run doesn't
  archive that one instead: the next run judges it.

Such a `kept` line names the indexes (`may_belong_to`, the likeliest first) and says what to do (`what_to_do`). The run
doesn't fail.

An image unrelated to the archived indexes can look like this: a vulnerable single-manifest image, pushed before an
index that was archived later. It is archived, or kept, where it would have been deleted.

### Fail Closed

When the function can't judge, it deletes and archives nothing:

- An API error, throttling that outlasts botocore's retries (standard mode, 10 attempts), or a page it can't read
  fails the run before any deletion: in the reads of ECR, Inspector, the repository's and the registry's policies,
  ECS and Lambda, and in the reads again before deleting.
- So does a task, service, service deployment or service revision ECS listed and doesn't describe.
- So does a manifest ECR doesn't return, an index that lists no manifests, or a botocore model without the fields
  above.
- A deletion ECR refuses fails the run, unless the image is already gone (`ImageNotFound`). ECR refuses to delete a
  manifest that an index still references (`ImageReferencedByManifestList`); the deletion order avoids that for the
  indexes the run read. Before the run fails, a `delete_failed` line names the image, the digests ECR did delete
  (`deleted_digests`) and the error. A manifest that only archived indexes still reference is no failure: it stays, and
  the image's line lists it in `kept_for_another_index`.
- An archive that ECR refuses, or answers without the status `ARCHIVED`, fails the run, unless the image is gone. An
  `archive_failed` line names the image, the digests ECR did archive (`archived_digests`), those that were gone
  (`missing_digests`) and the error. The next run archives the image with the findings; an attestation
  [stays ACTIVE](troubleshooting.md#an-archive-failed-part-way). An `archived` line lists only what ECR archived, and an
  image that was gone altogether is logged as `already_deleted` and not counted.
- A candidate with a manifest that is gone at the last look is kept, and the next run judges what is left.
- An index that the last look shows for the first time, and whose manifest ECR doesn't return, fails the run: it may
  reference a manifest of a candidate.

The function then fails, and the error alarm emails `vulnerable_image_cleanup_alarm_emails`.

### Dry Run

`vulnerable_image_cleanup_dry_run` is true by default. A dry run logs what it would delete or archive and calls neither,
and its role has no `ecr:BatchDeleteImage` and no `ecr:UpdateImageStorageClass` at all. Set it to false only once the
dry runs' `would_delete` and `would_archive` lines name images you can do without: **a deletion can't be undone.**
