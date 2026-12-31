# Contributing

Submit one new record in `catalog.json`, sorted by repository (case-insensitive) then module path. Keep all old records byte-for-byte equivalent as JSON values. Use the canonical public GitHub HTTPS repository URL (no suffix, branch, query, fragment, credentials or redirects), "." for the root or a relative slash-separated module path, the full lowercase 40-character Git commit SHA, and the exact `[package].name` and `[package].version` declared in that revision's `wang.toml`. The manifest's `[package].entry` must refer to an ordinary existing .wang source file. The directory checks metadata only; successful validation does not prove that code is safe, compatible, or runnable.

Metadata admission is limited to fresh, non-draft, one-commit PRs modifying only `catalog.json` and adding exactly one unique module. No PR checkout, package install, code execution, arbitrary fetch or secret is part of validation. The trusted default-branch hourly scanner rotates 20-PR windows across the oldest 100 open PRs and selects at most one eligible PR. It repeats full validation, then publishes an exact-head GitHub Actions status identifying the PR, base, head and trusted run. The public runner has read access and status-write permission only; it cannot merge PRs or change repository contents. Invalid proposals get no bot comments or rejection statuses. Backlogs beyond 100 may need manual review. GitHub may delay or drop schedules or disable an inactive public-repository schedule after 60 days; the hourly scan runs at minute 17 UTC.

### Maintainer setup and protected owner admission

The scanner starts disabled. A repository owner must verify an active exact main ruleset, strict up-to-date status checks requiring `awesome-wang/catalog` from the GitHub Actions app, standard merge commits, and explicitly empty bypass actors. Set the server-verified numeric `AWESOME_WANG_RULESET_ID` and `AWESOME_WANG_ACTIONS_APP_ID`. Set `AWESOME_WANG_SCAN_MODE` to `canary:<PR number>:<full head SHA>:<full base SHA>` for a single controlled addition and manually dispatch main once; hourly scheduling ignores canary mode. Use `enabled` only after reviewed real canary evidence. Unset it to disable the scanner.

A green metadata status is not merge authorization. GitHub can omit ruleset bypass metadata from the standard workflow token. Do not introduce an administration PAT, copy credentials into a runner, or grant merge permission to the status workflow. Instead, use `scripts/owner_merge.py` from an independently verified trusted default-main checkout, never from a PR branch. The operator uses the existing normal authenticated GitHub CLI, verifies explicit owner identity and trusted local source blobs, revalidates the exact PR and live no-bypass rule, and verifies the green status and its exact trusted run/app/job. It defaults to read-only dry run:

```sh
python3 -I -B scripts/owner_merge.py --pr PR_NUMBER --head FULL_HEAD_SHA --base FULL_BASE_SHA \
  --ruleset-id RULESET_ID --actions-app-id APP_ID \
  --expected-owner-login LOGIN --expected-owner-id USER_ID
```

Only a separately authorized exact admission may add `--apply`; then the operator uses the ordinary protected GitHub merge API with the exact head SHA. No force or policy bypass. A trusted owner-controlled automation may invoke that same exact operator only under separate authorization; no owner automation or token provisioning is installed by this repository. Missing metadata, stale source, failed status or denied merge fails closed. Updates, removals, other Git hosts, unusual manifests and stale proposals remain manual-review only.

## 中文

只编辑 `catalog.json`，新增一个条目，保留既有记录，按仓库（忽略大小写）及模块目录排序。仓库 URL 必须是公开 GitHub 仓库的标准 HTTPS 链接；根模块使用 "."，子模块使用相对目录；提交 SHA 必须完整固定；名称、版本必须与指定提交的 `wang.toml` 一致。自动验证只适用于最新主分支之上的单提交新增 PR；公开工作流仅写验证状态，不具备合并权限。另由已授权的维护者可信 CLI 核实实时规则、空绕过列表和精确状态后才可正常合并；不运行投稿代码、不安装依赖、不绕过分支保护。更新、删除、其他 Git 托管平台或无法验证的条目需要人工审查。
