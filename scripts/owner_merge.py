#!/usr/bin/env python3
"""Trusted owner-only admission operator. Obtain code from verified default main, never a PR."""
import argparse
from datetime import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("catalog_validator", ROOT / "scripts" / "validate_catalog.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


def bounded_gh(args, payload, env, *, timeout=25.0, stdout_cap=v.MAX_API, stderr_cap=4096):
    """Collect bounded stdout, discard bounded stderr; retire only our own child."""
    v.require(payload is None or isinstance(payload, bytes) and len(payload) <= 2048, "bounded owner request")
    stdout = bytearray()
    refused = threading.Event()
    readers = []
    process = None

    def consume(pipe, cap, sink):
        count = 0
        try:
            while True:
                # One extra byte detects overflow before accumulation. Never
                # buffer more than cap, and never retain stderr text.
                chunk = pipe.read(min(65536, cap - count + 1))
                if not chunk:
                    return
                count += len(chunk)
                if count > cap:
                    refused.set()
                    return
                if sink is not None:
                    sink.extend(chunk)
        except (OSError, ValueError):
            refused.set()

    deadline = time.monotonic() + timeout
    try:
        process = subprocess.Popen(args, stdin=subprocess.PIPE if payload is not None else subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0, env=env)
        for pipe, cap, sink in ((process.stdout, stdout_cap, stdout), (process.stderr, stderr_cap, None)):
            reader = threading.Thread(target=consume, args=(pipe, cap, sink), daemon=True)
            reader.start()
            readers.append(reader)
        if payload is not None:
            # The sole supported exact merge payload is tiny (less than 2 KiB);
            # no command or remote response is ever piped into a second process.
            if process.stdin.write(payload) != len(payload):
                raise v.ApiUnavailable("owner API request write incomplete")
            process.stdin.close()
        while process.poll() is None:
            if refused.is_set() or time.monotonic() >= deadline:
                raise v.ApiUnavailable("owner API bounded collection refused")
            refused.wait(min(0.05, max(0.0, deadline - time.monotonic())))
        for reader in readers:
            reader.join(max(0.0, deadline - time.monotonic()))
        if refused.is_set() or any(reader.is_alive() for reader in readers):
            raise v.ApiUnavailable("owner API bounded collection refused")
        return process.returncode, bytes(stdout)
    except (OSError, ValueError) as exc:
        if isinstance(exc, v.Invalid):
            raise
        raise v.ApiUnavailable("owner API unavailable") from None
    finally:
        if process is not None:
            # No process enumeration or machine-wide kill: only this Popen child.
            if process.poll() is None:
                try:
                    process.kill()
                except OSError:
                    pass
            try:
                process.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                raise v.ApiUnavailable("owner API child retirement refused") from None
            for reader in readers:
                reader.join(2)
            if any(reader.is_alive() for reader in readers):
                # A pipe cannot be trusted after a retirement failure. Daemon
                # readers prevent a hung one-shot operator; no result is used.
                raise v.ApiUnavailable("owner API reader retirement refused")
            for pipe in (process.stdin, process.stdout, process.stderr):
                if pipe is not None:
                    pipe.close()


class OwnerGh:
    """Use existing normal gh login, no token read, transfer or configuration changes."""
    def __init__(self):
        self.gh = shutil.which("gh")
        v.require(isinstance(self.gh, str), "gh unavailable")

    def _request(self, path, method="GET", payload=None):
        v.require(isinstance(path, str) and len(path) <= 2048
                  and (path.startswith("/repos/") or path in {"/user", "/apps/github-actions"})
                  and "://" not in path and "\\" not in path and "\n" not in path and "\r" not in path,
                  "fixed GitHub API path")
        if method != "GET":
            v.require(method == "PUT" and re.fullmatch(f"/repos/{v.REPO}/pulls/[1-9][0-9]*/merge", path),
                      "owner exact merge endpoint only")
        args = [self.gh, "api", "--hostname", "github.com", "--method", method, path[1:]]
        if payload is not None:
            args.extend(["--input", "-"])
        encoded = None if payload is None else json.dumps(payload).encode("ascii")
        code, response = bounded_gh(args, encoded, {**os.environ, "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1"})
        if code:
            raise v.ApiUnavailable("owner API refused; no retry") from None
        return v.json_text(response, v.MAX_API)

    def get(self, path):
        return self._request(path)

    def merge(self, number, head):
        v.require(type(number) is int and 0 < number < 10**15, "PR number")
        result = self._request(f"/repos/{v.REPO}/pulls/{number}/merge", "PUT",
                               {"sha": v.full_sha(head), "merge_method": "merge"})
        v.require(result.get("merged") is True, "protected merge not accepted")
        return v.full_sha(result.get("sha"))


def owner_identity(api, login, user_id):
    v.require(isinstance(login, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", login)
              and type(user_id) is int and user_id > 0, "expected owner identity")
    user = api.get("/user")
    v.require(user.get("login") == login and user.get("id") == user_id, "unexpected existing gh identity")
    repository = api.get(f"/repos/{v.REPO}")
    permissions = repository.get("permissions", {})
    v.require(repository.get("full_name") == v.REPO and repository.get("visibility") == "public"
              and repository.get("default_branch") == v.MAIN
              and permissions.get("admin") is True and permissions.get("push") is True,
              "owner repository authority not proven")
    member = api.get(f"/repos/{v.REPO}/collaborators/{login}/permission")
    v.require(member.get("permission") == "admin" and member.get("user", {}).get("login") == login,
              "owner collaborator authority not proven")


def verify_trusted_source(api, base, root=ROOT):
    # Defense in depth: caller must obtain these scripts from trusted default
    # main before executing. No PR checkout or local branch is executed for this.
    base = v.full_sha(base)
    ref = api.get(f"/repos/{v.REPO}/git/ref/heads/main")
    v.require(ref.get("ref") == "refs/heads/main" and ref["object"]["sha"] == base, "main advanced")
    commit = api.get(f"/repos/{v.REPO}/git/commits/{base}")
    v.require(commit.get("sha") == base, "trusted source commit")
    tree = commit["tree"]["sha"]
    for path in ("scripts/owner_merge.py", "scripts/validate_catalog.py", ".github/workflows/catalog.yml", v.CATALOG):
        raw = (root / path).read_bytes()
        sha = hashlib.sha1(f"blob {len(raw)}".encode() + b"\0" + raw).hexdigest()
        v.require(v.tree_file(api, v.REPO, tree, path.split("/")) == sha, "trusted source bytes differ")
    return (root / v.CATALOG).read_bytes()


def timestamp(value):
    v.require(isinstance(value, str), "status timestamp")
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    v.require(dt.tzinfo is not None, "status timestamp zone")
    return dt


def verify_exact_status(api, number, head, base, app_id):
    prefix = f"/repos/{v.REPO}"
    statuses = api.get(prefix + f"/commits/{v.full_sha(head)}/statuses?per_page=100")
    v.require(isinstance(statuses, list) and len(statuses) < 100, "status list absent or bounded")
    # REST returns statuses newest-first. Match the latest context, never search
    # an older success if a newer result for this exact check is red.
    selected = [x for x in statuses if x.get("context") == "awesome-wang/catalog"]
    v.require(bool(selected), "catalog status missing")
    status = selected[0]
    match = re.fullmatch(r"https://github\.com/neko233-com/awesome-wang/actions/runs/([1-9][0-9]{0,14})", status.get("target_url", ""))
    v.require(match is not None, "status not linked to the trusted workflow run")
    run_id = int(match[1])
    expected = v.status_payload(number, head, base, run_id)
    v.require(all(status.get(k) == value for k, value in expected.items())
              and status.get("creator", {}).get("login") == "github-actions[bot]", "exact app status not green")
    workflow = api.get(prefix + "/actions/workflows/catalog.yml")
    run = api.get(prefix + f"/actions/runs/{run_id}")
    v.require(workflow.get("path") == ".github/workflows/catalog.yml" and workflow.get("state") == "active"
              and run.get("workflow_id") == workflow.get("id") and run.get("id") == run_id
              and run.get("path") == ".github/workflows/catalog.yml" and run.get("head_branch") == "main"
              and run.get("head_sha") == base and run.get("event") in {"schedule", "workflow_dispatch"}
              and run.get("status") == "completed" and run.get("conclusion") == "success"
              and run.get("run_attempt") == 1, "trusted status workflow run not proven")
    suite = api.get(prefix + f"/check-suites/{v.positive_id(str(run.get('check_suite_id', '')))}")
    v.require(suite.get("app", {}).get("id") == app_id and suite.get("app", {}).get("slug") == "github-actions"
              and suite.get("head_sha") == base and suite.get("status") == "completed"
              and suite.get("conclusion") == "success", "workflow app provenance not proven")
    jobs = api.get(prefix + f"/actions/runs/{run_id}/jobs")
    rows = jobs.get("jobs")
    v.require(jobs.get("total_count") == 2 and isinstance(rows, list) and len(rows) == 2
              and {j.get("name"): j.get("conclusion") for j in rows} == {"validate": "success", "status": "success"},
              "trusted validation/status jobs not proven")
    proof = next(j for j in rows if j["name"] == "status")
    select = next(j for j in rows if j["name"] == "validate")
    v.require(any(x.get("name") == "Select and validate at most one catalog PR" and x.get("conclusion") == "success"
                  for x in select["steps"])
              and any(x.get("name") == "Revalidate and publish exact catalog status" and x.get("conclusion") == "success"
                      for x in proof["steps"]), "trusted steps not proven")
    v.require(timestamp(proof["started_at"]) <= timestamp(status["created_at"]) <= timestamp(proof["completed_at"]),
              "status time outside trusted job")
    return run_id


def check_live_pr(api, number, head, base):
    pr = api.get(f"/repos/{v.REPO}/pulls/{number}")
    ref = api.get(f"/repos/{v.REPO}/git/ref/heads/{v.MAIN}")
    v.require(pr.get("state") == "open" and pr.get("draft") is False
              and pr["head"]["sha"] == head and pr["base"]["sha"] == base
              and ref["object"]["sha"] == base, "PR or main advanced")


def admit(api, number, head, base, ruleset_id, app_id, login, user_id, apply=False, root=ROOT):
    owner_identity(api, login, user_id)
    raw = verify_trusted_source(api, base, root)
    v.validate_pr(api, number, head, base, raw)
    v.require_strict_rules(api, ruleset_id, app_id)
    run_id = verify_exact_status(api, number, head, base, app_id)
    # No merge on a status alone. Reprove current parent, change and manifest,
    # then read the live no-bypass rule and exact status immediately before it.
    v.validate_pr(api, number, head, base, raw)
    v.require(verify_exact_status(api, number, head, base, app_id) == run_id, "status run changed")
    v.require_strict_rules(api, ruleset_id, app_id)
    check_live_pr(api, number, head, base)
    if not apply:
        return None
    return api.merge(number, head)


def run():
    parser = argparse.ArgumentParser()
    parser.add_argument("--pr", type=int, required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--base", required=True)
    parser.add_argument("--ruleset-id", type=int, required=True)
    parser.add_argument("--actions-app-id", type=int, required=True)
    parser.add_argument("--expected-owner-login", required=True)
    parser.add_argument("--expected-owner-id", type=int, required=True)
    parser.add_argument("--apply", action="store_true", help="Require explicit owner authorization for this exact PR")
    a = parser.parse_args()
    result = admit(OwnerGh(), a.pr, v.full_sha(a.head), v.full_sha(a.base), a.ruleset_id,
                   a.actions_app_id, a.expected_owner_login, a.expected_owner_id, a.apply)
    print("Protected merge accepted:", result) if result else print("Owner checks passed; dry run, no merge.")


if __name__ == "__main__":
    try:
        run()
    except v.RuleRefusal as exc:
        raise SystemExit("Owner admission refused (" + exc.code + ").") from None
    except (v.Invalid, v.ApiUnavailable, ValueError, TypeError, KeyError, OSError) as exc:
        raise SystemExit("Owner admission refused (" + type(exc).__name__ + ").") from None
