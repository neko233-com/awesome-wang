"""Offline small fixtures; no network or module execution."""
import base64
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, MagicMock

# This file is run through python -m unittest discover -s scripts.
import validate_catalog as v

BASE = "1" * 40
HEAD = "2" * 40
ROOT = "3" * 40
NEXT = "4" * 40
MODULE = "5" * 40
TREE = "6" * 40
SUB = "7" * 40
SOURCE = "8" * 40
EXTERNAL = "ExampleOrg/example-wang"
URL = "https://github.com/" + EXTERNAL
RECORD = {"repository": URL, "module_path": "libs/Core", "revision": MODULE, "name": "Core", "version": "1.2.3"}
OLD = {"repository": "https://github.com/Acme/a", "module_path": ".", "revision": BASE, "name": "A", "version": "0.1.0"}
MANIFEST = b'[package]\nname = "Core"\nversion = "1.2.3"\nentry = "src/Main.wang"\n'
SRC_TREE = "9" * 40
LIBS_TREE = "a" * 40


def encode(modules):
    return (json.dumps({"schema": 1, "modules": modules}, sort_keys=True) + "\n").encode()


def sha(raw):
    return hashlib.sha1(f"blob {len(raw)}".encode() + b"\0" + raw).hexdigest()


def remote_blob(raw):
    return {"sha": sha(raw), "encoding": "base64", "size": len(raw), "content": base64.b64encode(raw).decode()}


def node(name, oid, typ="blob", mode="100644"):
    return {"path": name, "sha": oid, "type": typ, "mode": mode}


def remote_tree(oid, *rows):
    return {"sha": oid, "truncated": False, "tree": list(rows)}


class Fake:
    def __init__(self, data):
        self.data = data
        self.calls = []

    def get(self, path):
        self.calls.append(path)
        return self.data[path]


def fixture(manifest=MANIFEST, old=None, new=None, number=1, head=HEAD):
    old = encode([OLD]) if old is None else old
    new = encode([OLD, RECORD]) if new is None else new
    repo = "/repos/" + v.REPO
    ext = "/repos/" + EXTERNAL
    pr = {"number": number, "state": "open", "draft": False, "merged": False, "changed_files": 1, "commits": 1,
          "base": {"repo": {"full_name": v.REPO}, "ref": "main", "sha": BASE}, "head": {"sha": head, "repo": {"private": False, "full_name": "ExampleOrg/awesome-wang"}}}
    records = {
        repo + f"/pulls/{number}": pr,
        repo + "/git/ref/heads/main": {"ref": "refs/heads/main", "object": {"sha": BASE}},
        repo + "/git/commits/" + BASE: {"sha": BASE, "tree": {"sha": ROOT}},
        repo + "/git/commits/" + head: {"sha": head, "tree": {"sha": NEXT}, "parents": [{"sha": BASE}]},
        repo + "/git/trees/" + ROOT: remote_tree(ROOT, node(v.CATALOG, sha(old))),
        repo + "/git/trees/" + NEXT: remote_tree(NEXT, node(v.CATALOG, sha(new))),
        repo + f"/pulls/{number}/files?per_page=2": [{"filename": v.CATALOG, "status": "modified", "sha": sha(new)}],
        repo + "/git/blobs/" + sha(new): remote_blob(new),
        ext: {"full_name": EXTERNAL, "html_url": URL, "private": False, "visibility": "public",
              "archived": False, "disabled": False, "default_branch": "main"},
        ext + "/branches/main": {"commit": {"sha": MODULE}},
        ext + "/git/commits/" + MODULE: {"sha": MODULE, "tree": {"sha": TREE}},
        ext + "/git/trees/" + TREE: remote_tree(TREE, node("libs", LIBS_TREE, "tree", "040000")),
        ext + "/git/trees/" + LIBS_TREE: remote_tree(LIBS_TREE, node("Core", SUB, "tree", "040000")),
        ext + "/git/trees/" + SUB: remote_tree(SUB, node("wang.toml", sha(manifest)), node("src", SRC_TREE, "tree", "040000")),
        ext + "/git/blobs/" + sha(manifest): remote_blob(manifest),
        ext + "/git/trees/" + SRC_TREE: remote_tree(SRC_TREE, node("Main.wang", SOURCE)),
    }
    return Fake(records), old


class CatalogTests(unittest.TestCase):
    def test_seed(self):
        catalog = v.load_catalog(Path("catalog.json").read_bytes())
        self.assertEqual(len(catalog), 5)
        self.assertTrue(all(r["repository"].startswith("https://github.com/neko233-com/") for r in catalog.values()))

    def test_lf_crlf_and_no_final_newline(self):
        raw = encode([OLD, RECORD])
        for other in (raw, raw.replace(b"\n", b"\r\n"), raw.rstrip(b"\n")):
            self.assertEqual(v.addition(encode([OLD]), other), RECORD)

    def test_bare_cr_nul_and_duplicate_keys(self):
        for raw in (encode([OLD]).replace(b"\n", b"\r"), b'{"schema":1,"modules":[]}\0', b'{"schema":1,"schema":1,"modules":[]}'):
            with self.subTest(raw=raw), self.assertRaises(v.Invalid):
                v.load_catalog(raw)

    def test_refuse_non_addition(self):
        for records in ([OLD], [RECORD], [{**OLD, "version": "0.2.0"}, RECORD], [OLD, RECORD, {**RECORD, "module_path": "Another"}]):
            with self.subTest(records=records), self.assertRaises(v.Invalid):
                v.addition(encode([OLD]), encode(records))

    def test_duplicate_casefold(self):
        with self.assertRaises(v.Invalid):
            v.load_catalog(encode([RECORD, {**RECORD, "module_path": "libs/core"}]))

    def test_unsafe_url_path_revision_and_unknown_key(self):
        bad = [
            {"repository": "https://github.com.evil.example/a/b"}, {"repository": "https://github.com/a/b.git"},
            {"repository": "https://github.com/a/b?x=1"}, {"repository": "https://github.com/a@b/c"},
            {"module_path": "../x"}, {"module_path": "/x"}, {"module_path": r"x\y"},
            {"revision": "main"}, {"junk": 1}, {"version": "1.02.3"}, {"name": "name\nnew"},
        ]
        for change in bad:
            with self.subTest(change=change), self.assertRaises(v.Invalid):
                v.load_catalog(encode([{**RECORD, **change}]))

    def test_submodule_metadata_valid(self):
        api, old = fixture()
        self.assertEqual(v.validate_pr(api, 1, HEAD, BASE, old), RECORD)
        self.assertNotIn("/repos/" + EXTERNAL + "/git/blobs/" + SOURCE, api.calls)

    def test_crlf_manifest_valid(self):
        api, old = fixture(MANIFEST.replace(b"\n", b"\r\n"))
        self.assertEqual(v.validate_pr(api, 1, HEAD, BASE, old), RECORD)

    def test_manifest_mismatch(self):
        for raw in (MANIFEST.replace(b"1.2.3", b"1.2.4"), MANIFEST.replace(b"Core", b"Other"), MANIFEST.replace(b"src/Main.wang", b"../Main.wang")):
            api, old = fixture(raw)
            with self.subTest(raw=raw), self.assertRaises(v.Invalid):
                v.validate_pr(api, 1, HEAD, BASE, old)

    def test_private_or_redirected_repository(self):
        for key, value in (("private", True), ("visibility", "private"), ("full_name", "Other/other"), ("html_url", "https://github.com/other/other")):
            api, old = fixture()
            api.data["/repos/" + EXTERNAL][key] = value
            with self.subTest(key=key), self.assertRaises(v.Invalid):
                v.validate_pr(api, 1, HEAD, BASE, old)

    def test_stale_base_or_head(self):
        api, old = fixture()
        api.data["/repos/" + v.REPO + "/git/ref/heads/main"]["object"]["sha"] = HEAD
        with self.assertRaises(v.Invalid):
            v.validate_pr(api, 1, HEAD, BASE, old)
        api, old = fixture()
        api.data["/repos/" + v.REPO + "/git/commits/" + HEAD]["parents"] = [{"sha": MODULE}]
        with self.assertRaises(v.Invalid):
            v.validate_pr(api, 1, HEAD, BASE, old)

    def test_other_file_or_rename(self):
        for changes in ({"filename": "README.md"}, {"status": "renamed"}, {"previous_filename": "old.json"}):
            api, old = fixture()
            api.data["/repos/" + v.REPO + "/pulls/1/files?per_page=2"][0].update(changes)
            with self.subTest(changes=changes), self.assertRaises(v.Invalid):
                v.validate_pr(api, 1, HEAD, BASE, old)

    def test_other_root_tree_or_catalog_mode(self):
        api, old = fixture()
        api.data["/repos/" + v.REPO + "/git/trees/" + NEXT]["tree"].append(node("other.md", SOURCE))
        with self.assertRaises(v.Invalid):
            v.validate_pr(api, 1, HEAD, BASE, old)
        api, old = fixture()
        api.data["/repos/" + v.REPO + "/git/trees/" + NEXT]["tree"][0]["mode"] = "100755"
        with self.assertRaises(v.Invalid):
            v.validate_pr(api, 1, HEAD, BASE, old)

    def test_bad_git_blob_identity(self):
        api, old = fixture()
        new = encode([OLD, RECORD])
        api.data["/repos/" + v.REPO + "/git/blobs/" + sha(new)]["content"] = base64.b64encode(b"x" * len(new)).decode()
        with self.assertRaises(v.Invalid):
            v.validate_pr(api, 1, HEAD, BASE, old)

    def test_symlink_and_truncated_tree(self):
        api, old = fixture()
        api.data["/repos/" + EXTERNAL + "/git/trees/" + SUB]["tree"][0]["mode"] = "120000"
        with self.assertRaises(v.Invalid):
            v.validate_pr(api, 1, HEAD, BASE, old)
        api, old = fixture()
        api.data["/repos/" + EXTERNAL + "/git/trees/" + SUB]["truncated"] = True
        with self.assertRaises(v.Invalid):
            v.validate_pr(api, 1, HEAD, BASE, old)

    def test_unreachable_revision(self):
        api, old = fixture()
        ext = "/repos/" + EXTERNAL
        api.data[ext + "/branches/main"]["commit"]["sha"] = HEAD
        api.data[ext + f"/compare/{MODULE}...{HEAD}?per_page=1"] = {"merge_base_commit": {"sha": BASE}, "status": "diverged"}
        with self.assertRaises(v.Invalid):
            v.validate_pr(api, 1, HEAD, BASE, old)

    def rule_fixture(self):
        rule = {"type": "required_status_checks", "parameters": {
            "strict_required_status_checks_policy": True,
            "required_status_checks": [{"context": "awesome-wang/catalog", "integration_id": 123}]}}
        active = {**rule, "ruleset_id": 42, "ruleset_source_type": "Repository", "ruleset_source": v.REPO}
        detail = {"id": 42, "source_type": "Repository", "source": v.REPO, "target": "branch",
                  "enforcement": "active", "conditions": {"ref_name": {"include": ["refs/heads/main"], "exclude": []}},
                  "bypass_actors": [], "rules": [rule]}
        return Fake({"/apps/github-actions": {"id": 123, "slug": "github-actions"},
                     f"/repos/{v.REPO}/rules/branches/main": [active],
                     f"/repos/{v.REPO}/rulesets/42?includes_parents=false": detail})

    def test_strict_rule_required(self):
        api = self.rule_fixture()
        v.require_strict_rules(api, 42, 123)
        path = f"/repos/{v.REPO}/rules/branches/main"
        for rule in ([], [{"type":"required_status_checks","parameters":{"strict_required_status_checks_policy": False,"required_status_checks":[{"context":"awesome-wang/catalog", "integration_id": 123}]}}]):
            api = self.rule_fixture()
            api.data[path] = rule
            with self.assertRaises(v.Invalid):
                v.require_strict_rules(api, 42, 123)

    def test_missing_wrong_or_duplicate_app_source(self):
        path = f"/repos/{v.REPO}/rules/branches/main"
        for checks in ([{"context": "awesome-wang/catalog"}],
                       [{"context": "awesome-wang/catalog", "integration_id": 124}],
                       [{"context": "awesome-wang/catalog", "integration_id": 123}, {"context": "awesome-wang/catalog", "integration_id": 123}]):
            api = self.rule_fixture()
            api.data[path][0]["parameters"]["required_status_checks"] = checks
            with self.subTest(checks=checks), self.assertRaises(v.Invalid):
                v.require_strict_rules(api, 42, 123)
        for app in ({"id": 124, "slug": "github-actions"}, {"id": 123, "slug": "untrusted-app"}, {}):
            api = self.rule_fixture()
            api.data["/apps/github-actions"] = app
            with self.subTest(app=app), self.assertRaises(v.Invalid):
                v.require_strict_rules(api, 42, 123)

    def test_bypass_missing_nonempty_or_evaluate_ruleset(self):
        path = f"/repos/{v.REPO}/rulesets/42?includes_parents=false"
        changes = [
            {"bypass_actors": None},
            {"bypass_actors": [{"actor_id": 123, "actor_type": "Integration", "bypass_mode": "always"}]},
            {"bypass_actors": [{"actor_id": None, "actor_type": "OrganizationAdmin", "bypass_mode": "pull_request"}]},
            {"enforcement": "evaluate"}, {"enforcement": "disabled"}, {"id": 43},
            {"source_type": "Organization"}, {"target": "tag"},
            {"conditions": {"ref_name": {"include": ["~ALL"], "exclude": []}}},
        ]
        for change in changes:
            api = self.rule_fixture()
            api.data[path].update(change)
            with self.subTest(change=change), self.assertRaises(v.Invalid):
                v.require_strict_rules(api, 42, 123)
        api = self.rule_fixture()
        del api.data[path]["bypass_actors"]
        with self.assertRaises(v.Invalid):
            v.require_strict_rules(api, 42, 123)

    def test_fixed_rule_refusal_categories_no_remote_values(self):
        detail = f"/repos/{v.REPO}/rulesets/42?includes_parents=false"
        active = f"/repos/{v.REPO}/rules/branches/main"
        cases = [
            ("/apps/github-actions", {"id": 124, "slug": "private-fixture"}, "E_RULE_APP_IDENTITY"),
            (active, [], "E_RULE_ACTIVE_STRICT_SOURCE"),
            (active, {}, "E_RULE_EFFECTIVE_LIST"),
        ]
        for path, value, code in cases:
            api = self.rule_fixture()
            api.data[path] = value
            with self.subTest(code=code), self.assertRaises(v.RuleRefusal) as exc:
                v.require_strict_rules(api, 42, 123)
            self.assertEqual(exc.exception.code, code)
            self.assertEqual(str(exc.exception), code)
        for changes, code in (({"bypass_actors": None}, "E_RULE_BYPASS_METADATA_UNAVAILABLE"),
                              ({"bypass_actors": [{"actor_id": 99, "actor_type": "User"}]}, "E_RULE_BYPASS_CONFIGURED"),
                              ({"enforcement": "evaluate"}, "E_RULESET_IDENTITY"),
                              ({"conditions": {}}, "E_RULESET_SCOPE"),
                              ({"rules": None}, "E_RULESET_RULES_UNAVAILABLE")):
            api = self.rule_fixture()
            api.data[detail].update(changes)
            with self.subTest(code=code), self.assertRaises(v.RuleRefusal) as exc:
                v.require_strict_rules(api, 42, 123)
            self.assertEqual(exc.exception.code, code)
        api = self.rule_fixture()
        del api.data[detail]["bypass_actors"]
        with self.assertRaises(v.RuleRefusal) as exc:
            v.require_strict_rules(api, 42, 123)
        self.assertEqual(exc.exception.code, "E_RULE_BYPASS_METADATA_UNAVAILABLE")
        for path, code in (("/apps/github-actions", "E_RULE_APP_API_UNAVAILABLE"),
                           (active, "E_RULE_EFFECTIVE_API_UNAVAILABLE"),
                           (detail, "E_RULESET_API_UNAVAILABLE")):
            api = self.rule_fixture()
            del api.data[path]
            with self.subTest(code=code), self.assertRaises(v.RuleRefusal) as exc:
                v.require_strict_rules(api, 42, 123)
            self.assertEqual(exc.exception.code, code)
        api = self.rule_fixture()
        with self.assertRaises(v.RuleRefusal) as exc:
            v.require_strict_rules(api, 0, 123)
        self.assertEqual(exc.exception.code, "E_RULE_SETUP_IDS")

    def test_ruleset_detail_mismatch(self):
        api = self.rule_fixture()
        path = f"/repos/{v.REPO}/rulesets/42?includes_parents=false"
        api.data[path]["rules"] = [{"type": "required_status_checks", "parameters": {
            "strict_required_status_checks_policy": True,
            "required_status_checks": [{"context":"awesome-wang/catalog", "integration_id":123}, {"context":"other", "integration_id":123}]}}]
        with self.assertRaises(v.Invalid):
            v.require_strict_rules(api, 42, 123)

    def test_canary_authority_exact_and_unset(self):
        for setting in ("", "true", f"canary:2:{HEAD}:{BASE}", f"canary:1:{BASE}:{BASE}", f"canary:1:{HEAD}:{HEAD}"):
            with self.subTest(setting=setting), self.assertRaises(v.Invalid):
                v.merge_authority(1, HEAD, BASE, setting)
        v.merge_authority(1, HEAD, BASE, f"canary:1:{HEAD}:{BASE}")
        v.merge_authority(1, HEAD, BASE, "enabled")
        for value in (None, "", "-1", "01", "1.2", "1\n"):
            with self.subTest(value=value), self.assertRaises(v.Invalid):
                v.positive_id(value)

    def test_native_json_header_and_status_actor(self):
        api = object.__new__(v.GitHub)
        api.token = "fixture-token"
        api.opener = MagicMock()
        response = api.opener.open.return_value.__enter__.return_value
        expected = v.status_payload(1, HEAD, BASE, 345)
        value = {**expected, "creator": {"login": "github-actions[bot]"}}
        response.read.return_value = json.dumps(value).encode()
        api.publish_validated_status(1, HEAD, BASE, 345)
        request = api.opener.open.call_args.args[0]
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.get_header("Content-type"), "application/json")
        self.assertEqual(json.loads(request.data), expected)
        self.assertEqual(request.full_url, f"https://api.github.com/repos/{v.REPO}/statuses/{HEAD}")
        api._request = Mock(return_value={**expected, "creator": {"login": "untrusted"}})
        with self.assertRaises(v.Invalid):
            api.publish_validated_status(1, HEAD, BASE, 345)

    def test_status_only_runner_can_never_merge(self):
        api = object.__new__(v.GitHub)
        api.token = "fixture-token"
        api.opener = MagicMock()
        self.assertFalse(hasattr(api, "merge"))
        with self.assertRaises(v.Invalid):
            api._request(f"/repos/{v.REPO}/pulls/1/merge", method="PUT", payload={"sha": HEAD})
        api.opener.open.assert_not_called()

    def test_invalid_status_job_never_publishes(self):
        from unittest.mock import patch
        env = {"GITHUB_EVENT_NAME":"workflow_dispatch", "GITHUB_REF":"refs/heads/main",
               "GITHUB_SHA":BASE, "GITHUB_REPOSITORY":v.REPO, "GH_TOKEN":"fixture-token",
               "AWESOME_WANG_SCAN_MODE":f"canary:1:{HEAD}:{BASE}",
               "AWESOME_WANG_RULESET_ID":"42", "AWESOME_WANG_ACTIONS_APP_ID":"123",
               "AWESOME_WANG_SELECTED_NUMBER":"1", "AWESOME_WANG_SELECTED_HEAD":HEAD,
               "AWESOME_WANG_SELECTED_BASE":BASE, "GITHUB_RUN_ID":"345"}
        api = Mock()
        with patch.object(v.os, "environ", env), patch.object(v, "GitHub", return_value=api), \
             patch.object(v.Path, "read_bytes", return_value=encode([OLD])), \
             patch.object(v.argparse.ArgumentParser, "parse_args", return_value=Mock(mode="status")), \
             patch.object(v, "validate_pr", side_effect=v.Invalid("invalid candidate")):
            with self.assertRaises(v.Invalid):
                v.run()
        api.publish_validated_status.assert_not_called()

    def test_status_rule_missing_bypass_is_not_merge_authority(self):
        detail = f"/repos/{v.REPO}/rulesets/42?includes_parents=false"
        api = self.rule_fixture()
        del api.data[detail]["bypass_actors"]
        v.require_status_rule(api, 42, 123)
        with self.assertRaises(v.RuleRefusal) as exc:
            v.require_strict_rules(api, 42, 123)
        self.assertEqual(exc.exception.code, "E_RULE_BYPASS_METADATA_UNAVAILABLE")
        api = self.rule_fixture()
        api.data[detail]["bypass_actors"] = [{"actor_id": 99}]
        with self.assertRaises(v.RuleRefusal):
            v.require_status_rule(api, 42, 123)

    def test_trusted_schedule_and_manual_canary_modes(self):
        canary = f"canary:1:{HEAD}:{BASE}"
        self.assertEqual(v.trusted_run("schedule", "refs/heads/main", BASE, v.REPO, "enabled"), BASE)
        self.assertEqual(v.trusted_run("workflow_dispatch", "refs/heads/main", BASE, v.REPO, canary), BASE)
        for event, ref, setting in (("pull_request", "refs/heads/main", "enabled"),
                                    ("pull_request_target", "refs/heads/main", "enabled"),
                                    ("workflow_run", "refs/heads/main", "enabled"),
                                    ("schedule", "refs/heads/main", canary),
                                    ("workflow_dispatch", "refs/heads/main", "enabled"),
                                    ("schedule", "refs/heads/other", "enabled"),
                                    ("schedule", "refs/heads/main", "")):
            with self.subTest(event=event, ref=ref, setting=setting), self.assertRaises(v.Invalid):
                v.trusted_run(event, ref, BASE, v.REPO, setting)

    def test_exact_canary_is_not_discovered_or_reselected(self):
        api, old = fixture()
        self.assertEqual(v.select_pr(api, BASE, f"canary:1:{HEAD}:{BASE}", old, 0), (1, HEAD))
        self.assertNotIn(f"/repos/{v.REPO}/pulls?state=open&base=main&sort=created&direction=asc&per_page=100", api.calls)
        with self.assertRaises(v.Invalid):
            v.select_pr(api, BASE, f"canary:1:{HEAD}:{HEAD}", old, 0)

    def test_hourly_deterministic_rotation_one_candidate_and_no_state(self):
        from unittest.mock import patch
        path = f"/repos/{v.REPO}/pulls?state=open&base=main&sort=created&direction=asc&per_page=100"
        rows = [{"number": n, "state": "open", "draft": False,
                 "base": {"sha": BASE}, "head": {"sha": HEAD}} for n in range(1, 42)]
        api = Fake({path: rows})
        def check(_api, number, _head, _base, _raw):
            if number not in (2, 22, 41):
                raise v.Invalid("inadmissible")
        with patch.object(v, "validate_pr", side_effect=check) as verify:
            self.assertEqual(v.select_pr(api, BASE, "enabled", encode([OLD]), 0), (2, HEAD))
            self.assertEqual(v.select_pr(api, BASE, "enabled", encode([OLD]), 1), (22, HEAD))
            self.assertEqual(v.select_pr(api, BASE, "enabled", encode([OLD]), 2), (41, HEAD))
            self.assertEqual(v.select_pr(api, BASE, "enabled", encode([OLD]), 3), (2, HEAD))
            self.assertEqual([c.args[1] for c in verify.call_args_list], [1, 2, 21, 22, 41, 1, 2])
        self.assertEqual(api.calls, [path] * 4)

    def test_scan_global_api_failure_stops_no_retry(self):
        from unittest.mock import patch
        path = f"/repos/{v.REPO}/pulls?state=open&base=main&sort=created&direction=asc&per_page=100"
        api = Fake({path: [{"number": n, "state":"open", "draft":False, "base":{"sha": BASE}, "head":{"sha":HEAD}} for n in (1,2)]})
        with patch.object(v, "validate_pr", side_effect=v.ApiUnavailable("rate limit")) as verify:
            with self.assertRaises(v.ApiUnavailable):
                v.select_pr(api, BASE, "enabled", encode([OLD]), 0)
            self.assertEqual(verify.call_count, 1)

    def test_malformed_untrusted_content_does_not_starve_valid_pr(self):
        from unittest.mock import patch
        import sys
        prior_limit = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(4300)
        self.addCleanup(sys.set_int_max_str_digits, prior_limit)
        huge_toml = MANIFEST + b"extra = " + b"9" * 4301 + b"\n"
        self.assertLess(len(huge_toml), v.MAX_MANIFEST)
        with self.assertRaises(ValueError) as oversized:
            v.tomllib.loads(huge_toml.decode())
        self.assertIs(type(oversized.exception), ValueError)
        path = f"/repos/{v.REPO}/pulls?state=open&base=main&sort=created&direction=asc&per_page=100"
        good_head = "b" * 40
        rows = [{"number": n, "state": "open", "draft": False,
                 "base": {"sha": BASE}, "head": {"sha": h}} for n, h in ((1, HEAD), (2, good_head))]
        invalids = [
            {"new": b'{"schema":1,"modules":['},
            {"new": b'{"schema":1,"modules":["\xff"]}'},
            {"manifest": b'[package\nname = "Core"'},
            {"manifest": b'[package]\nname = "\xff"\n'},
            {"manifest": huge_toml},
        ]
        original = v.validate_pr
        for invalid in invalids:
            bad, raw = fixture(**invalid)
            good, _ = fixture(number=2, head=good_head)
            # Separate complete API fixtures model two independent candidates;
            # both run the actual validator/content parser, not mock results.
            calls = []
            def validate(_api, number, head, base, trusted):
                calls.append(number)
                return original(bad if number == 1 else good, number, head, base, trusted)
            with self.subTest(invalid=invalid), patch.object(v, "validate_pr", side_effect=validate):
                self.assertEqual(v.select_pr(Fake({path: rows}), BASE, "enabled", raw, 0), (2, good_head))
                self.assertEqual(calls, [1, 2])

    def test_invalid_trusted_source_stops_before_api(self):
        api = Fake({})
        for raw in (b'{"schema":1,"modules":[', b'{"schema":1,"schema":1,"modules":[]}', b'\xff'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                v.select_pr(api, BASE, "enabled", raw, 0)
        self.assertEqual(api.calls, [])

    def test_api_json_decode_failure_is_not_candidate_invalid(self):
        from unittest.mock import patch
        path = f"/repos/{v.REPO}/pulls?state=open&base=main&sort=created&direction=asc&per_page=100"
        rows = [{"number": n, "state": "open", "draft": False,
                 "base": {"sha": BASE}, "head": {"sha": HEAD}} for n in (1, 2)]
        api = Fake({path: rows})
        with patch.object(v, "validate_pr", side_effect=json.JSONDecodeError("API", "{", 0)) as verify:
            with self.assertRaises(json.JSONDecodeError):
                v.select_pr(api, BASE, "enabled", encode([OLD]), 0)
            self.assertEqual(verify.call_count, 1)

    def test_private_or_missing_head_repository_refused(self):
        for repo in (None, {"private": True, "full_name": "A/private"}, {"full_name": "A/unknown"}):
            api, old = fixture()
            api.data["/repos/" + v.REPO + "/pulls/1"]["head"]["repo"] = repo
            with self.subTest(repo=repo), self.assertRaises(v.Invalid):
                v.validate_pr(api, 1, HEAD, BASE, old)

    def test_no_untrusted_output_injection(self):
        from unittest.mock import patch, mock_open
        output = mock_open()
        with patch.object(v.Path, "open", output):
            v.write_selection("fixture-output", (1, HEAD), BASE)
            output().write.assert_called_once_with(f"number=1\nhead={HEAD}\nbase={BASE}\n")
        with patch.object(v.Path, "open", output):
            with self.assertRaises(v.Invalid):
                v.write_selection("fixture-output", (1, HEAD + "\nEVIL=x"), BASE)

    def test_no_redirect(self):
        with self.assertRaises(v.Invalid):
            v.NoRedirect().redirect_request(None, None, 302, "", {}, "https://elsewhere.example/")
