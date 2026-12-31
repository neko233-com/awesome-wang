#!/usr/bin/env python3
"""Validate metadata only. Never execute code from catalog repositories."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import tomllib
import urllib.error
import urllib.request

REPO = "neko233-com/awesome-wang"
MAIN = "main"
CATALOG = "catalog.json"
MAX_CATALOG = 512 * 1024
MAX_MANIFEST = 64 * 1024
MAX_API = 4 * 1024 * 1024
SHA = re.compile(r"[0-9a-f]{40}")
REPO_URL = re.compile(r"https://github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9][A-Za-z0-9_.-]{0,99})")
SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,127}")
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
FIELDS = {"repository", "module_path", "revision", "name", "version"}


class Invalid(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Invalid(reason)


def text(raw, limit):
    require(isinstance(raw, bytes) and 0 < len(raw) <= limit, "text size")
    require(b"\x00" not in raw and b"\r" not in raw.replace(b"\r\n", b"\n"), "NUL or bare CR")
    return raw.decode("utf-8")


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "duplicate JSON key")
        out[key] = value
    return out


def reject_constant(_):
    raise Invalid("non-JSON numeric constant")


def json_text(raw, limit):
    return json.loads(text(raw, limit), object_pairs_hook=unique_object, parse_constant=reject_constant)


def safe_path(path, *, root=False):
    require(isinstance(path, str) and len(path) <= 320, "module or entry path")
    if root and path == ".":
        return []
    parts = path.split("/")
    require(1 <= len(parts) <= 8 and all(SEGMENT.fullmatch(p) and not p.endswith(".") for p in parts), "unsafe path")
    return parts


def full_sha(value):
    require(isinstance(value, str) and SHA.fullmatch(value), "full lowercase SHA required")
    return value


def repository(value):
    m = REPO_URL.fullmatch(value) if isinstance(value, str) else None
    require(m and not m[2].lower().endswith(".git") and not m[2].endswith("."), "canonical GitHub repo required")
    return m[1] + "/" + m[2]


def key(record):
    return record["repository"].casefold(), record["module_path"].casefold()


def load_catalog(raw):
    payload = json_text(raw, MAX_CATALOG)
    require(isinstance(payload, dict) and set(payload) == {"schema", "modules"}, "catalog fields")
    require(type(payload["schema"]) is int and payload["schema"] == 1, "schema")
    modules = payload["modules"]
    require(isinstance(modules, list) and len(modules) <= 2048, "catalog count")
    for record in modules:
        require(isinstance(record, dict) and set(record) == FIELDS, "record fields")
        repository(record["repository"])
        safe_path(record["module_path"], root=True)
        full_sha(record["revision"])
        require(isinstance(record["name"], str) and NAME.fullmatch(record["name"]), "name")
        require(isinstance(record["version"], str) and len(record["version"]) <= 128 and VERSION.fullmatch(record["version"]), "version")
    keys = [key(record) for record in modules]
    require(keys == sorted(set(keys)), "unsorted or duplicate repository/module path")
    return {key(record): record for record in modules}


def addition(before, after):
    old, new = load_catalog(before), load_catalog(after)
    require(len(new) == len(old) + 1 and all(new.get(k) == value for k, value in old.items()), "only one addition permitted")
    return next(value for k, value in new.items() if k not in old)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Invalid("unexpected GitHub redirect")


class GitHub:
    def __init__(self, token):
        require(isinstance(token, str) and 0 < len(token) <= 4096, "missing GitHub token")
        self.token = token
        self.opener = urllib.request.build_opener(NoRedirect())

    def _request(self, path, *, method="GET", payload=None):
        require((path.startswith("/repos/") or (path == "/apps/github-actions" and method == "GET"))
                and "://" not in path and "\\" not in path and "\n" not in path, "API path")
        request = urllib.request.Request("https://api.github.com" + path, method=method,
            headers={"Accept": "application/vnd.github+json", "Authorization": "Bearer " + self.token,
                     "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "awesome-wang-validator/1",
                     **({"Content-Type": "application/json"} if payload is not None else {})},
            data=None if payload is None else json.dumps(payload).encode("ascii"))
        try:
            with self.opener.open(request, timeout=15) as response:
                raw = response.read(MAX_API + 1)
        except urllib.error.HTTPError as exc:
            raise Invalid(f"GitHub API HTTP {exc.code}; manual review required") from None
        return json_text(raw, MAX_API)

    def get(self, path):
        return self._request(path)

    def publish_validated_status(self, head):
        result = self._request(f"/repos/{REPO}/statuses/{full_sha(head)}", method="POST",
                               payload={"state": "success", "context": "awesome-wang/catalog",
                                        "description": "Trusted metadata-only catalog validation passed"})
        require(result.get("state") == "success" and result.get("context") == "awesome-wang/catalog"
                and result.get("creator", {}).get("login") == "github-actions[bot]", "status creator or state not accepted")

    def merge(self, number, head):
        full_sha(head)
        require(type(number) is int and number > 0, "PR number")
        result = self._request(f"/repos/{REPO}/pulls/{number}/merge", method="PUT",
                               payload={"sha": head, "merge_method": "merge"})
        require(isinstance(result, dict) and result.get("merged") is True, "GitHub did not merge")
        return full_sha(result.get("sha"))


def blob(api, repo, sha, limit):
    d = api.get(f"/repos/{repo}/git/blobs/{full_sha(sha)}")
    require(d.get("sha") == sha and d.get("encoding") == "base64", "blob identity or encoding")
    require(type(d.get("size")) is int and 0 < d["size"] <= limit, "blob size")
    encoded = d.get("content")
    require(isinstance(encoded, str) and len(encoded) <= limit * 2, "encoded blob size")
    raw = base64.b64decode("".join(encoded.splitlines()), validate=True)
    require(len(raw) == d["size"] and hashlib.sha1(f"blob {len(raw)}".encode() + b"\0" + raw).hexdigest() == sha, "blob hash")
    return raw


def tree_file(api, repo, root, parts):
    require(parts, "empty tree path")
    sha = full_sha(root)
    for i, name in enumerate(parts):
        d = api.get(f"/repos/{repo}/git/trees/{sha}")
        require(d.get("sha") == sha and d.get("truncated") is False, "tree identity or truncation")
        rows = [row for row in d["tree"] if row.get("path") == name]
        require(len(rows) == 1, "missing or ambiguous tree path")
        row = rows[0]
        if i < len(parts) - 1:
            require(row.get("type") == "tree" and row.get("mode") == "040000", "not an ordinary directory")
        else:
            require(row.get("type") == "blob" and row.get("mode") in {"100644", "100755"}, "not an ordinary file")
        sha = full_sha(row.get("sha"))
    return sha


def catalog_tree(api, root):
    root = full_sha(root)
    d = api.get(f"/repos/{REPO}/git/trees/{root}")
    require(d.get("sha") == root and d.get("truncated") is False, "catalog root tree identity")
    rows = {}
    for row in d["tree"]:
        name = row["path"]
        require(name not in rows, "duplicate root tree path")
        rows[name] = (row["mode"], row["type"], full_sha(row["sha"]))
    require(CATALOG in rows and rows[CATALOG][:2] == ("100644", "blob"), "catalog must remain an ordinary non-executable file")
    oid = rows.pop(CATALOG)[2]
    return oid, rows


def verify_module(api, record):
    repo = repository(record["repository"])
    base = f"/repos/{repo}"
    metadata = api.get(base)
    require(metadata.get("full_name") == repo and metadata.get("html_url") == record["repository"]
            and metadata.get("private") is False and metadata.get("visibility") == "public"
            and metadata.get("archived") is False and metadata.get("disabled") is False, "repository must be public, current and canonical")
    revision = full_sha(record["revision"])
    # Resolve the public default branch without interpolating an arbitrary URL or ref.
    branch = metadata.get("default_branch")
    from urllib.parse import quote
    require(isinstance(branch, str) and 0 < len(branch) <= 255 and "\x00" not in branch, "default branch")
    default = api.get(base + "/branches/" + quote(branch, safe=""))
    default_sha = full_sha(default["commit"]["sha"])
    if default_sha != revision:
        ancestry = api.get(base + f"/compare/{revision}...{default_sha}?per_page=1")
        require(ancestry.get("merge_base_commit", {}).get("sha") == revision and ancestry.get("status") in {"ahead", "identical"},
                "revision must be reachable from public default branch; otherwise manual review")
    commit = api.get(base + f"/git/commits/{revision}")
    require(commit.get("sha") == revision, "commit identity")
    root = full_sha(commit["tree"]["sha"])
    parts = safe_path(record["module_path"], root=True)
    manifest_sha = tree_file(api, repo, root, parts + ["wang.toml"])
    manifest = tomllib.loads(text(blob(api, repo, manifest_sha, MAX_MANIFEST), MAX_MANIFEST))
    package = manifest.get("package")
    require(isinstance(package, dict) and package.get("name") == record["name"] and package.get("version") == record["version"],
            "manifest package name or version mismatch")
    entry = package.get("entry")
    require(isinstance(entry, str) and entry.endswith(".wang"), "manifest Wang entry")
    tree_file(api, repo, root, parts + safe_path(entry))


def validate_pr(api, number, expected_head, expected_base, trusted_catalog):
    require(type(number) is int and number > 0, "PR number")
    expected_head, expected_base = full_sha(expected_head), full_sha(expected_base)
    base = f"/repos/{REPO}"
    pr = api.get(base + f"/pulls/{number}")
    require(pr.get("number") == number and pr.get("state") == "open" and pr.get("draft") is False
            and pr.get("merged") is False and pr.get("changed_files") == 1 and pr.get("commits") == 1, "not a fresh one-file one-commit PR")
    require(pr["base"]["repo"]["full_name"] == REPO and pr["base"]["ref"] == MAIN
            and pr["base"]["sha"] == expected_base and pr["head"]["sha"] == expected_head, "PR coordinates changed")
    ref = api.get(base + "/git/ref/heads/" + MAIN)
    require(ref.get("ref") == "refs/heads/" + MAIN and ref["object"]["sha"] == expected_base, "main advanced")
    commit = api.get(base + f"/git/commits/{expected_head}")
    require(commit.get("sha") == expected_head and [p["sha"] for p in commit["parents"]] == [expected_base], "head parent is not exact current main")
    parent = api.get(base + f"/git/commits/{expected_base}")
    require(parent.get("sha") == expected_base, "base commit")
    base_blob, base_paths = catalog_tree(api, parent["tree"]["sha"])
    require(hashlib.sha1(f"blob {len(trusted_catalog)}".encode() + b"\0" + trusted_catalog).hexdigest() == base_blob,
            "trusted base catalog differs from Git blob")
    head_blob, head_paths = catalog_tree(api, commit["tree"]["sha"])
    require(base_paths == head_paths, "other root tree entries changed")
    files = api.get(base + f"/pulls/{number}/files?per_page=2")
    require(isinstance(files, list) and len(files) == 1 and files[0].get("filename") == CATALOG
            and files[0].get("status") == "modified" and files[0].get("sha") == head_blob
            and "previous_filename" not in files[0], "unexpected PR diff")
    record = addition(trusted_catalog, blob(api, REPO, head_blob, MAX_CATALOG))
    verify_module(api, record)
    return record


def positive_id(value):
    require(isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,14}", value), "missing verified numeric setup ID")
    return int(value)


def merge_authority(number, head, base, setting):
    # Unset is the default. An explicit private repo-admin setting may authorize one
    # exact reviewed canary; general activation is a separate later operator decision.
    require(setting == "enabled" or setting == f"canary:{number}:{head}:{base}",
            "automatic merge is not activated for this exact PR")


def require_strict_rules(api, ruleset_id, actions_app_id):
    require(type(ruleset_id) is int and ruleset_id > 0 and type(actions_app_id) is int and actions_app_id > 0,
            "verified setup IDs required")
    # Fixed, public GitHub App slug; never derive an API path from PR contents.
    app = api.get("/apps/github-actions")
    require(type(app.get("id")) is int and app["id"] == actions_app_id and app.get("slug") == "github-actions",
            "unexpected GitHub Actions app identity")
    base = f"/repos/{REPO}"
    active = api.get(base + f"/rules/branches/{MAIN}")
    require(isinstance(active, list), "active rules unavailable")

    def exact_check(rule):
        if not isinstance(rule, dict) or rule.get("type") != "required_status_checks":
            return False
        p = rule.get("parameters")
        if not isinstance(p, dict) or p.get("strict_required_status_checks_policy") is not True:
            return False
        checks = p.get("required_status_checks")
        if not isinstance(checks, list):
            return False
        selected = [c for c in checks if isinstance(c, dict) and c.get("context") == "awesome-wang/catalog"]
        return (len(selected) == 1 and type(selected[0].get("integration_id")) is int
                and selected[0] == {"context": "awesome-wang/catalog", "integration_id": actions_app_id})

    matches = [r for r in active if exact_check(r) and type(r.get("ruleset_id")) is int
               and r["ruleset_id"] == ruleset_id and r.get("ruleset_source_type") == "Repository"
               and r.get("ruleset_source") == REPO]
    require(len(matches) == 1, "active exact app-pinned strict rule not proven")
    detail = api.get(base + f"/rulesets/{ruleset_id}?includes_parents=false")
    require(type(detail.get("id")) is int and detail["id"] == ruleset_id and detail.get("source_type") == "Repository"
            and detail.get("source") == REPO and detail.get("target") == "branch" and detail.get("enforcement") == "active",
            "ruleset identity or active enforcement not proven")
    require(detail.get("conditions") == {"ref_name": {"include": ["refs/heads/main"], "exclude": []}},
            "ruleset must target exactly main")
    # GitHub omits bypass_actors unless the caller may write this ruleset. Missing
    # is NOT equivalent to empty; no admin PAT, custom bypass or elevated token.
    require("bypass_actors" in detail and isinstance(detail["bypass_actors"], list)
            and detail["bypass_actors"] == [], "ruleset bypass actors are not proven empty")
    declared = detail.get("rules")
    require(isinstance(declared, list), "ruleset rules unavailable")
    matching = [r for r in declared if exact_check(r)]
    require(len(matching) == 1 and matching[0]["parameters"] == matches[0]["parameters"],
            "declared and active ruleset parameters differ")

def event_identity(path):
    event = json_text(Path(path).read_bytes(), MAX_API)
    pr = event["pull_request"]
    require(event.get("number") == pr.get("number") and pr["base"]["repo"]["full_name"] == REPO
            and pr["base"]["ref"] == MAIN, "unexpected event")
    return event["number"], full_sha(pr["head"]["sha"]), full_sha(pr["base"]["sha"])


def run():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["validate", "merge"])
    args = parser.parse_args()
    require(os.environ.get("GITHUB_REPOSITORY") == REPO and os.environ.get("GITHUB_EVENT_NAME") == "pull_request_target", "trusted workflow only")
    n, head, base = event_identity(os.environ["GITHUB_EVENT_PATH"])
    require(os.environ.get("GITHUB_SHA") == base, "workflow is not exact trusted base")
    if args.mode == "merge":
        merge_authority(n, head, base, os.environ.get("AWESOME_WANG_AUTOMERGE", ""))
        ruleset_id = positive_id(os.environ.get("AWESOME_WANG_RULESET_ID"))
        actions_app_id = positive_id(os.environ.get("AWESOME_WANG_ACTIONS_APP_ID"))
    api = GitHub(os.environ["GH_TOKEN"])
    raw = Path(CATALOG).read_bytes()
    record = validate_pr(api, n, head, base, raw)
    print("Metadata verified:", record["repository"], record["module_path"], record["revision"])
    if args.mode == "merge":
        require_strict_rules(api, ruleset_id, actions_app_id)
        api.publish_validated_status(head)
        require_strict_rules(api, ruleset_id, actions_app_id)
        # Recheck live PR and ref immediately before standard protected merge; exact HEAD
        # is atomically guarded by GitHub, strict rules enforce current-base status.
        pr = api.get(f"/repos/{REPO}/pulls/{n}")
        ref = api.get(f"/repos/{REPO}/git/ref/heads/{MAIN}")
        require(pr.get("state") == "open" and pr.get("draft") is False and pr["head"]["sha"] == head
                and pr["base"]["sha"] == base and ref["object"]["sha"] == base, "PR or main advanced")
        print("Merged:", api.merge(n, head))


if __name__ == "__main__":
    try:
        run()
    except (Invalid, ValueError, KeyError, TypeError, OSError) as exc:
        # Fixed diagnostics only: never print remote bodies, request tokens, or untrusted content.
        raise SystemExit("Catalog check failed; manual review required (" + type(exc).__name__ + ").") from None
