# Secret detection gate for GitLab CI

Blocks the pipeline before any test job runs when a secret (API key, token,
private key, password...) is found in the code pushed.

## Files

| File | Put it at | Purpose |
|---|---|---|
| `ci/secret-scan.sh` | `ci/secret-scan.sh` in your repo | Runs gitleaks on the right commit range; regex fallback if gitleaks is missing |
| `.gitleaks.toml` | repo root | Keeps gitleaks' built-in rules + your allowlist |
| `.gitlab-ci.yml` | merge into your existing one | New `secrets` stage + `secret_detection` job |

## Drop it into an existing pipeline

1. Copy `ci/secret-scan.sh` and `.gitleaks.toml` into the repo.
2. In your `.gitlab-ci.yml`, add `secrets` as the **first** entry of `stages:`.
   If you don't declare `stages:`, GitLab uses `.pre, build, test, deploy, .post`:
   you can instead set `stage: .pre` on the job and skip editing `stages`.
3. Paste the `secret_detection` job (and optionally `secret_detection_full`).
4. Optional: add `needs: ["secret_detection"]` to test jobs that already use `needs`
   (jobs with `needs: []` skip stage ordering and would otherwise run in parallel).
5. Push a branch and check the job. To test it, commit a fake key such as
   `AKIAIOSFODNN7EXAMPLA` on a throwaway branch: the job must go red.
6. Project > Settings > Merge requests: tick "Pipelines must succeed" so a red
   scan actually blocks the merge.

## What it scans

- Merge request pipeline: only the MR's commits (`CI_MERGE_REQUEST_DIFF_BASE_SHA..HEAD`).
- Branch push: only the pushed commits (`CI_COMMIT_BEFORE_SHA..HEAD`).
- New branch / first push: current files.
- `SCAN_MODE=full` (nightly schedule job): whole history, catches old leaks.

## False positives

- Inline: add a `# gitleaks:allow` comment on the line.
- One finding: put its `Fingerprint` (from the job log) in `.gitleaksignore`.
- Whole path or pattern: edit `[[allowlists]]` in `.gitleaks.toml`.

## Local use (before you push)

```sh
sh ci/secret-scan.sh              # uses gitleaks if installed, else the regex fallback
SCAN_MODE=dir sh ci/secret-scan.sh
```
For a pre-commit hook: `gitleaks git --pre-commit --staged --redact`.

## If it finds a real secret

Rotate / revoke the credential first. Deleting it in a new commit does not help:
it stays in git history and in any clone or fork.

## Notes

- Uses the official `zricethezav/gitleaks:v8.30.1` image (latest tag as of Dec 2026).
  Mirror it in your own registry if runners can't reach Docker Hub.
- GitLab also ships a built-in template (`include: template: Jobs/Secret-Detection.gitlab-ci.yml`),
  but it runs in the `test` stage and does not block by default; this setup is a hard gate.
