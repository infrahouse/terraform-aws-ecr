# Troubleshooting

Problems you may meet, what causes them, and what to do.

## Terraform

### `terraform init` Finds No AWS Provider Version

```
Error: Failed to query available provider packages

Could not retrieve the list of available versions for provider hashicorp/aws:
no available releases match the given constraints ~> 5.0, >= 5.31.0, >=
6.0.0, < 7.0.0
```

The module needs AWS provider 6.0 or later, below 7.0, and your root module pins provider 5. The floor holds whether
the vulnerable image cleanup is on or off: Terraform installs a module's providers either way, and the cleanup's
dependencies need AWS provider 6.0.

Upgrade the root module to AWS provider 6 (`version = "~> 6.0"`), then run `terraform init -upgrade`. The module
also needs Terraform 1.9 or later, below 2.0: another version stops with `Unsupported Terraform Core version`.

### `terraform plan` Fails with `Invalid Block`

```
Error: Invalid Block

  with module.ecr.data.aws_ecr_lifecycle_policy_document.repo,
  on .terraform/modules/ecr/policy.tf line 6, in data "aws_ecr_lifecycle_policy_document" "repo":
   6: data "aws_ecr_lifecycle_policy_document" "repo" {

Block rule must have a configuration value as the provider has marked it as
required
```

No lifecycle input is set, so the policy has no rule. `terraform validate` passes; `terraform plan` doesn't. Set at
least one of `expire_count_tagged`, `expire_days_tagged`, `expire_count_untagged`, `expire_days_untagged`,
`rollback_candidate_retain_count`, `rollback_candidate_retain_days`, or a tag in `retain_tags`.

### `terraform plan` Fails: `tag_prefix_list or tag_pattern_list is required`

`expire_count_tagged` or `expire_days_tagged` is set without a tag filter. Set `tag_prefix_list` or
`tag_pattern_list`; `tag_pattern_list = ["*"]` selects every tagged image.

### `terraform apply` Fails: `Rules must contain unique sets of tags per storage class`

```
InvalidParameterException: Invalid parameter at 'LifecyclePolicyText' failed to satisfy constraint:
'Lifecycle policy validation failure: Rules must contain unique sets of tags per storage class.'
```

ECR refuses a policy with two rules on the same tag filter. That happens when both inputs of a pair are set:

- `rollback_candidate_retain_count` and `rollback_candidate_retain_days`;
- `expire_count_tagged` and `expire_days_tagged`.

`terraform plan` doesn't catch it; ECR refuses the policy at apply, after the repository is created. Keep one input of
each pair. For the rollback candidates, prefer the count (see
[Configuration](configuration.md#lifecycle-rollback-candidates)).

### `terraform apply` Fails: `Only one rule can select Untagged images per storage class`

Both `expire_count_untagged` and `expire_days_untagged` are set. ECR allows one rule for untagged images: keep one.

### `terraform apply` Fails: `only one of tagPrefixList or tagPatternList can be populated`

```
Lifecycle policy validation failure: If policy has a tagged rule only one of tagPrefixList or tagPatternList can
be populated. Both can't be populated at same time
```

Both `tag_prefix_list` and `tag_pattern_list` are set. Keep one. A prefix `v` is the pattern `v*`.

### An Input Fails Validation

The module checks its inputs at plan, and its error says what is wrong. The ones you are most likely to meet:

- `rollback_candidate_retain_count must be >= 2`: a lower count risks expiring the image that runs.
- `retain_tags holds exact image tags`: a tag with a wildcard or a character ECR tags can't hold.
- `vulnerable_image_cleanup_alarm_emails needs at least one address`: the cleanup is on without an alarm email.
- `vulnerable_image_cleanup_min_severity must be CRITICAL, HIGH, MEDIUM or LOW, in capitals`.
- `vulnerable_image_cleanup_archive_retain_days must be a whole number from 90 to 2147483647`: ECR refuses a lifecycle
  policy with any other number.
- `enable_vulnerable_image_cleanup_archive_superseded archives the rollback candidates the cleanup protects`: it is on
  with `vulnerable_image_cleanup_protect_rollback_candidates` off, which deletes them. Set only one of the two.

### `terraform apply` Fails While Building the Cleanup's Package

```
ERROR: Required command 'python3' not found
```

or `ERROR: jq is required but not installed`. With the cleanup on, terraform-aws-lambda-monitored builds the
function's package on the host that runs Terraform: `python3` and `pip3` build it, and its scripts call the AWS CLI
and `jq`. Install the missing one there, or run Terraform where they are.

## The Vulnerable Image Cleanup

Everything below reads the function's log group, `/aws/lambda/<function name>`. Get the name from the module's
`vulnerable_image_cleanup_function_name` output, then:

```bash
aws logs tail "/aws/lambda/$FUNCTION" --since 1d --format short
```

Each run logs JSON lines, one per image, with `"action"`: `would_delete` or `deleted`, `would_archive` or `archived`,
`kept`, `left_by_cap`, `recheck`, `delete_failed` or `archive_failed`, and a `summary` line.

### A Dry Run Would Delete Nothing

Read the `summary` line:

```json
{"summary": {"archived": 0, "candidates": 0, "deleted": 0, "dropped_on_recheck": 0, "dry_run": true,
 "images_in_use_by": {"ecr_pull_record": 1, "ecs": 3, "inspector": 0, "lambda": 0}, "images_seen": 42,
 "judged_never_pulled": 0, "left_by_cap": 0, "manifests_seen": 120, "not_superseded_because": [],
 "protected": {"in_archived_index": 0, "in_use": 3, "in_use_unknown": 9, "not_active": 0, "recent": 2, "restored": 0,
 "retained_tag": 1, "rollback_candidate": 5},
 "pulled_on_recheck": 0, "repository": "my-service", "superseded": 0,
 "view": {"complete": false, "ecs_clusters": 2, "ecs_running_tasks": 6, "ecs_service_revisions": 3,
 "ecs_services": 3, "ecs_task_definitions": 4, "incomplete_because": ["repository policy allows account 111122223333"],
 "lambda_image_versions": 0}, "vulnerable": 14, "would_archive": 0, "would_delete": 0}}
```

- **`vulnerable` is 0.** No ACTIVE Inspector finding at or above `vulnerable_image_cleanup_min_severity` with a fix
  available names an image in this repository. Check that Inspector scans ECR images in the repository's account and
  Region, and that its findings have a fix (`fixAvailable` YES): the cleanup counts no other finding.
- **Every vulnerable image is protected.** `protected` counts the vulnerable images by reason, and each `kept` line
  gives an image's `reasons`. An image may have several. This is the cleanup working as meant: it deletes only what
  nothing protects. The reason you are most likely to see is `in_use_unknown`, below.

### An Image Is Kept as `in_use_unknown`

The cleanup can't tell whether something runs the image, so it keeps it. Its `kept` line says
`"use_judged_by": "unknown"`. Nothing in ECS or Lambda runs it, and one of its platform images, or the image itself if
it is a single manifest, is in one of these cases:

- **Inspector gives no in-use data on it, ECR recorded a pull before the soak, and the view isn't complete.**
  `last_pulled_at` is older than `vulnerable_image_cleanup_soak_days`, and the summary's `view` says
  `"complete": false`. `incomplete_because` says why: who outside the account the repository's or the registry's
  policy lets pull, such as `"repository policy allows account 111122223333"`, where a long-running task that pulled
  it then may still run it; or an ECS service that shows no revision, so not the digest its tag resolved to. Once
  neither holds, such an image is deleted, if nothing else protects it.
- **Inspector gives part of its in-use data:** one of `inUseCount` and `lastInUseAt` without the other, one coverage
  record with both and another without, or in-use data on its findings without a coverage record.
- **Inspector gives no in-use data, ECR has no pull record, and it was pushed before 2022-03-03.** AWS released ECR's
  pull time on 2022-03-02, so such an image may have been pulled without a record.

Nothing in the module overrides this. The image stays until the lifecycle policy expires it, until Inspector
reports its use, or, for the first case, until the view is complete. If you
have made sure that nothing runs it, you can delete it yourself: the index first, then its platform images and
attestation, with their digests from its `kept` line.

```bash
aws ecr batch-delete-image --repository-name my-service --image-ids imageDigest=sha256:<index digest>
```

### An Image Something Runs Is `would_delete`

The cleanup judged it not in use. Look at its line: `use_judged_by` and `never_pulled` say how, and `in_use_by` is
empty: nothing in ECS or Lambda in the repository's account and Region runs it.

The cleanup doesn't see:

- EKS;
- Docker run directly on EC2;
- an ECS task started by a schedule or by hand, outside a service, unless it runs at the time;
- CodeBuild and App Runner;
- other Regions;
- anything else in the account that pulls from ECR, such as AWS Batch or SageMaker;
- something outside the account that pulls with a role of this account.

ECR's pull record misses some pulls:

- **A first pull within the last day.** ECR refreshes the pull time at least once every 24 hours, so an old image
  deployed for the first time today may not show its pull yet.
- **A pull from elsewhere.** ECR records a pull in the repository that served it. A replica in another Region or
  account, or a copy of the image in another repository, runs without a pull recorded here.
- **A pull by a principal in the registry's pull-time update exclusions.**

Put the tag that the running service or task uses in `retain_tags`. Do it before you turn deletion on: a deletion
can't be undone. Before it decides, the cleanup reads the pull records of every candidate's platform images again, 13
times over two minutes, then the running ECS tasks, and last every image's tags and status once more. The `recheck` line
shows whose pull records it read, the newer pulls it found and the candidates it dropped, and `pulled_on_recheck` and
`dropped_on_recheck` count them. A dropped candidate's `kept` line says why. `late` has the images that only the last
look showed: none of them is deleted or archived in that run.

### A Run Deletes Fewer Images Than It Could

`vulnerable_image_cleanup_max_deletions` (10 by default) caps each run, deletions and archives together. An image index
with its manifests counts as one. The oldest go first, and each image the cap leaves gets a `left_by_cap` line; the next
run takes them.

### A Vulnerable Rollback Candidate Isn't Archived

With `enable_vulnerable_image_cleanup_archive_superseded` on, and the fix deployed:

- **The summary's `not_superseded_because` isn't empty.** The run couldn't compare the candidates with every image in
  use or retained, so it archived none. It lists the images and what is missing. Most often Inspector doesn't scan one
  of them: `Inspector's scan is INACTIVE/...` gives its reason, such as an unsupported operating system or a scan that
  expired. The retained image of a tool nobody rebuilds blocks the rule the same way: drop its tag from `retain_tags`,
  or rebuild it. The others:
    - `its use is unknown` is [the case above](#an-image-is-kept-as-in_use_unknown). With `as ECR first listed it during
      the run`, someone pushed it while the function ran: the next run judges it.
    - `it references ..., which ECR's list of images doesn't have` is an index with a manifest missing: push that image
      again.
    - `... is ARCHIVED, so Inspector doesn't scan it`, or `ACTIVATING`, is an image in use or retained that is in the
      archive. [Restore it](#restore-an-archived-image), or drop its tag from `retain_tags`. With `NOT_LISTED`, it was
      deleted during the run.
    - `Inspector gives no vulnerability id for a finding on it`: that finding may be any vulnerability, also one of the
      candidate's. The rule waits until Inspector closes the finding or gives it an id.
    - `Inspector doesn't say which image this finding is on`, after a finding's ARN: it may be on an image in use or
      retained. The rule waits until Inspector closes the finding, or its resource names the image. Look it up with
      `aws inspector2 list-findings --filter-criteria '{"findingArn":[{"comparison":"EQUALS","value":"<ARN>"}]}'`.
- **Its `kept` line has another reason** beside `rollback_candidate`: `recent` for a week after its push, unless
  `enable_vulnerable_image_cleanup_min_age_newer_only` is on; `in_use` through the soak; `restored`; or
  [`in_archived_index`](#an-image-is-kept-as-in_archived_index).
- **Its `fixed_vulnerabilities` is empty.** An image in use or retained has every one of its vulnerabilities too. The
  fix isn't deployed everywhere: look for an old image that a scheduled task pins, or a service that wasn't
  redeployed. A finding to which Inspector gave no vulnerability id is never among them: `vulnerabilities` shows its
  title or its ARN.
- **`fixed_vulnerabilities` names some, and `rollback_candidate` is its only reason.** ECR doesn't list a manifest that
  its index references, so what uses it isn't known.

### Restore an Archived Image

An archived image can't be pulled: ECR answers `ImageInaccessible`, and a task that needs it can't start. Restoring it
takes 18 to 25 minutes.

1. Put its tag in `retain_tags` and apply. Otherwise the lifecycle policy, which goes by its old push time, deletes the
   restored image at its next run, within a day, unless it is among the newest rollback candidates.
2. Take its manifests from its `archived` line: those in `digests`, the index first, and those in
   `kept_for_another_index`, which another index needed then. A later run may have archived these with that other index,
   and ECR refuses the index until every manifest it references is ACTIVE. Without the line, list the archived images.
   The one with the tag is the index, and its manifests have about the same push time:

    ```bash
    aws ecr describe-images --repository-name my-service --filter tagStatus=ANY,imageStatus=ARCHIVED \
        --query 'imageDetails[].[imagePushedAt,imageDigest,join(`,`,imageTags||`[]`)]' --output text | sort
    ```

3. Look up the status of the index and of every manifest, by digest:

    ```bash
    aws ecr describe-images --repository-name my-service --filter tagStatus=ANY,imageStatus=ANY --output text \
      --query 'imageDetails[?contains(`["sha256:<index>","sha256:<manifest>"]`,imageDigest)].[imageDigest,imageStatus]'
    ```

    - `ARCHIVED`: restore it, in the next steps.
    - `ACTIVATING`: it is on its way back. Don't restore it again, only wait for it.
    - `ACTIVE`: it needs nothing.
    - **Not in the answer:** it was deleted, by the lifecycle policy
      (`vulnerable_image_cleanup_archive_retain_days` after the archive) or by hand, and nothing brings it back. If the
      index or a manifest is missing, stop here: don't restore the rest. Push the same image again from a registry that
      still has it, or build that version again and deploy the new digest.

4. Restore every manifest that is `ARCHIVED`, the platform image and the attestation, but not the index yet:

    ```bash
    aws ecr update-image-storage-class --repository-name my-service --image-id imageDigest=sha256:<manifest> \
        --target-storage-class STANDARD
    ```

5. Repeat step 3 until it shows every manifest as `ACTIVE`, 9 to 16 minutes. They are `ACTIVATING` on the way.
6. Restore the index with the command of step 4, if it is `ARCHIVED`, and repeat step 3 until it is `ACTIVE` too.

The cleanup protects the restored image for `vulnerable_image_cleanup_min_age_days` from the restore, and leaves a
restore in progress alone. Inspector scans the image, and reports its findings again.

### An Image Is Kept as `in_archived_index`

The image is ACTIVE, or a manifest of it is, and an index in the archive may reference that manifest too. ECR refuses to
delete it while that index is there. Its `kept` line lists the indexes in `may_belong_to`, the likeliest first. Either
an archive or a restore stopped halfway, or someone restored a manifest that this image shares with an archived one:

- **You want the archived image back.** Restore its index, as above. Its manifests must all be ACTIVE first.
- **You don't, and nothing else needs this one.** No task, service or function runs it by its digest, as nothing can
  pull it from the archive, and nobody is restoring an image that shares it. Archive this image too, and its findings
  close. An index goes before its manifests:

    ```bash
    aws ecr update-image-storage-class --repository-name my-service --image-id imageDigest=sha256:<digest> \
        --target-storage-class ARCHIVE
    ```

With `enable_vulnerable_image_cleanup_archive_superseded` on, the cleanup finishes an archive that stopped by itself. It
never undoes a restore, even one that was left halfway: this line comes back every run until you do one or the other.

### An Image Stays `restored` for Good

`restored` holds for `vulnerable_image_cleanup_min_age_days` from the restore, `last_activated_at`. When ECR shows that
a manifest was archived and is ACTIVE, and gives no time of a restore since, that can't be counted, and the cleanup
keeps the image. Its `kept` line says so in `what_to_do`. To close its findings, archive it with the command above, or
delete it.

### An Archive Failed Part Way

`UpdateImageStorageClass failed`, or `ECR was asked to archive ..., and shows it as ...`. The `archive_failed` line has
the image's `digests` in order, those ECR did archive (`archived_digests`) and those that were gone (`missing_digests`).
The digest whose call failed may be in the archive all the same, when only ECR's answer got lost. So look up what every
one of them is now:

```bash
aws ecr describe-images --repository-name my-service --filter tagStatus=ANY,imageStatus=ANY --output text --query \
    'imageDetails[].[imagePushedAt,imageDigest,imageStatus,lastArchivedAt,lastActivatedAt,join(`,`,imageTags||`[]`)]'
```

An `ARCHIVED` index beside an ACTIVE manifest doesn't prove that an archive stopped. Someone may be restoring the image,
manifests first, or another image may need that manifest. Take it for an archive that stopped only if all of this holds:

- **The run archived the index:** it is in `archived_digests`. Without that, as after a run that
  [timed out](#a-run-timed-out), its `lastArchivedAt` is within the time of the run.
- **Nobody has restored any of it since:** the index and its manifests are not `ACTIVATING`, and no manifest has a
  `lastActivatedAt` later than the index's `lastArchivedAt`. One that is ACTIVE and has a `lastArchivedAt`, but no
  `lastActivatedAt` after it, was restored at a time that ECR doesn't give: you can't tell.
- **Nothing else needs the manifest:** it has no tag of its own, it isn't in `kept_for_another_index`, no task, service
  or function runs it by its digest, and no other index is `ACTIVATING` that may reference it. ECR itself refuses to
  archive a manifest that an ACTIVE index references.

If one of these doesn't hold, or you can't tell, archive nothing by hand.
[An Image Is Kept as `in_archived_index`](#an-image-is-kept-as-in_archived_index) has the choices. If all of them hold:

- **The image with the findings** is the last in `digests`. With the rule on, the next run judges it by the same times,
  and archives it by itself if nothing protects it.
- **The attestation**, `unknown/unknown` in the index, has no findings, so no run looks at it again. It stays ACTIVE,
  and ECR refuses to delete it while the archived index is there. It does no harm, and is billed as any image. You may
  archive it with the command [above](#an-image-is-kept-as-in_archived_index). The same goes for another platform's
  image without findings.
- **To undo the archive instead**, restore what was archived, the index last, as
  [above](#restore-an-archived-image).

### A Run Timed Out

`Task timed out after ... seconds`: Lambda stopped the run, after 900 seconds with
`enable_vulnerable_image_cleanup_archive_superseded` on, after 300 without. Such a run logs no exception, no `summary`,
and no `delete_failed` or `archive_failed` line. Whether it can have changed anything shows in its `recheck` line, which
a run logs after its last read and before it deletes or archives the first image. The lines of one run have the same
request ID.

- **No `recheck` line: the run was still reading, and changed nothing.** While that happens in every run, nothing is
  deleted. Give it less to read. With the rule on, a run that has something to archive reads every finding on the images
  in use or retained twice, 100 at a time and about 0.4 seconds for each 100, and waits 2 minutes in between. By that
  arithmetic, not a measurement, 900 seconds are enough for roughly 90,000 findings on those images. Every published
  version of a container image function counts as in use: delete the versions nobody needs. Take tags that no longer
  matter out of `retain_tags`. Or turn the rule off: then the run doesn't read those findings.
- **A `recheck` line: the run may have deleted or archived images, or a part of one.** An image's `deleted` or
  `archived` line comes only when all of it is done, so without one you still don't know. Look at what is there now,
  with the command [above](#an-archive-failed-part-way). The line's `read_again` has the platform images of the
  candidates, and `dropped` the candidates that the run then kept, by their index:
    - **A digest that isn't in the answer** was deleted, by the run or by something else, and nothing brings it back.
      If only the index is gone, its manifests are images of their own now.
    - **An index that is `ARCHIVED`, with a manifest that is ACTIVE,** may be an archive that the run left halfway, or a
      restore that someone started. [Above](#an-archive-failed-part-way) is how to tell. Until you can, archive nothing
      by hand.

The next run reads the repository afresh and judges what is left. It may get further, or stop at another point, so look
at its lines too.

### Go Back to 1.1.1 or Older

The cleanup of 1.1.1 and older reads the manifest of every index, and of every image whose type ECR doesn't give. ECR
returns none for an image in the archive. So while the archive holds one of these, every run fails with
`ECR didn't return these manifests` and `ImageInaccessible`, and deletes nothing. That doesn't end by itself: the
lifecycle rule that empties the archive is gone too. If you only want no more archives, don't go back: set
`enable_vulnerable_image_cleanup_archive_superseded = false`. To go back:

1. Set that input to `false` and apply, so that no run archives another image.
2. List the images that aren't ACTIVE, with their types:

    ```bash
    aws ecr describe-images --repository-name my-service --filter tagStatus=ANY,imageStatus=ANY --output text \
      --query 'imageDetails[?imageStatus!=`ACTIVE`].[imageStatus,imageManifestMediaType,imageDigest,imageTags[0]]'
    ```

    Two kinds stop the old cleanup: an index, which has `image.index` or `manifest.list` in its type, and an image whose
    type is `None`. It doesn't read the others, so they can stay.

3. Settle each index and each `None`, one at a time:

    - **Restore it** if you want the image, if you don't know what it is, or if something may need one of its manifests:
      a task that runs it by digest, or a tag of its own. Put its tag in `retain_tags` first, as older versions don't
      protect a restored image. Then [restore it](#restore-an-archived-image), and wait until it is ACTIVE. One that is
      `ACTIVATING` is on its way: only wait.
    - **Delete it** if nobody needs the image. Delete this digest only, not what it references:

        ```bash
        aws ecr batch-delete-image --repository-name my-service --image-ids imageDigest=sha256:<index>
        ```

        The command succeeds when ECR refuses, too: check that `failures` in its answer is empty.

4. Repeat step 2. Go on only when it lists no index and no `None`.
5. Change the module's version, and remove the inputs that it doesn't have.

You don't have to delete what a deleted index referenced. But only that index made ECR refuse to delete these manifests:
from then on the cleanup and the lifecycle policy may delete an ACTIVE one like any other image. If something needs it,
give it a tag that is in `retain_tags`. An `ARCHIVED` one stays, and is billed, until someone deletes it. Before you
delete one by hand, check for that digest that:

- its status is `ARCHIVED` now, and nobody is restoring its image: no other manifest of it is `ACTIVATING`, or ACTIVE
  since a restore;
- no tag that you need is on it;
- no task, service or function runs it, by its own digest or through another index.

Then check `failures` again: ECR refuses one that another index still references.

If you went back already and the runs fail, do steps 2 to 4, or upgrade again.

### The Alarm Fired: A Run Failed

The function fails closed: when it can't read or judge, it fails before it deletes anything, and lambda-monitored's
error alarm, `<function name>-errors-immediate`, emails `vulnerable_image_cleanup_alarm_emails`. The log has the
exception and its message:

- **`Task timed out after ... seconds`.** Lambda stopped the run, and there is no exception.
  [A run timed out](#a-run-timed-out) says how to tell what it changed.
- **An AWS error, such as `AccessDeniedException` or `ThrottlingException`.** A call failed after botocore's retries
  (standard mode, 10 attempts). Throttling clears by itself; the next run tries again.
- **`ImageNotFoundException`, or `ECR didn't return the images [...]`.** An image it read again was deleted during
  the run, by the lifecycle policy or by hand. The next run reads the repository afresh.
- **`ECR didn't return these manifests`, or `ECR didn't return the manifests of [...]`.** It couldn't read an index's
  manifest, so it doesn't know what the index references.
- **`AccessDeniedException` from ECS or Lambda.** The function's role reads ECS and Lambda in the repository's account
  and Region; a service control policy or a permissions boundary may deny it. Without those reads, what runs would go
  unseen.
- **`ECS didn't describe these tasks`, `ECS didn't describe the services [...]`, or the same of service deployments
  or service revisions.** Something ECS listed was gone when the function asked about it. The next run reads ECS
  afresh.
- **`The manifest of ... wasn't read`, or `The index ... lists no manifests`.** It couldn't map an index to its
  manifests.
- **`botocore ... models ... without [...]: the package's boto3 is too old to judge.`** The function's package has a
  boto3 older than 1.41, which its `requirements.txt` asks for (`boto3 ~= 1.41`).
- **`ECR refused to delete`, or `BatchDeleteImage failed`.** A deletion failed part way. See below.
- **`UpdateImageStorageClass failed`, or `ECR was asked to archive ..., and shows it as ...`.**
  [An archive failed part way](#an-archive-failed-part-way).

### `ImageReferencedByManifestList`

```text
{"action": "delete_failed", "deleted_digests": ["sha256:..."], "error": "ECR refused to delete: [{...
 'failureCode': 'ImageReferencedByManifestList', 'failureReason': 'Requested image referenced by manifest list:
 [sha256:...]'}]", ...}
```

ECR refuses to delete a manifest that an index in the repository still references. The cleanup deletes an index
before its manifests, and keeps a manifest that another index still references, so this means an index it didn't read
references the manifest: one pushed during the run, for instance.

The `delete_failed` line names the image, the digests ECR did delete (`deleted_digests`) and the error, and the run
fails. A deletion can't be undone, so check `deleted_digests`: an index may be gone while its platform images stay,
untagged. After `BatchDeleteImage failed`, the last call may have deleted more, when only ECR's answer got lost: look up
what is there, with the command [above](#an-archive-failed-part-way). The next run reads the repository afresh and
judges what is left.

You get the same refusal when you delete a platform image by hand before its index. Delete the index first.

### The Alarm Email Never Arrives

AWS sends each address in `vulnerable_image_cleanup_alarm_emails` a confirmation email from SNS. Alarms reach an
address only after the link in it is followed. Look for the email, or check the subscriptions of the function's SNS
topic in the SNS console.

## Getting Help

[Open an issue](https://github.com/infrahouse/terraform-aws-ecr/issues/new) with:

- the module's version;
- the `terraform plan` or `terraform apply` output;
- for the cleanup, the `summary` line and the lines of the images in question.
