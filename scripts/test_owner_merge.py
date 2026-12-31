"""Offline owner operator security tests; no actual gh or remote mutation."""
import json
import unittest
from unittest.mock import Mock, patch
import owner_merge as owner

v = owner.v
BASE = "1" * 40
HEAD = "2" * 40
RESULT = "3" * 40
RUN = 345
APP = 15368
RULE = 42
P = f"/repos/{v.REPO}"


class Fake:
    def __init__(self, values):
        self.values = values
        self.merge = Mock(return_value=RESULT)

    def get(self, path):
        return self.values[path]


def status_fixture():
    st = {**v.status_payload(1, HEAD, BASE, RUN), "creator": {"login": "github-actions[bot]"},
          "created_at": "2026-01-01T00:00:10Z"}
    jobs = {"total_count": 2, "jobs": [
        {"name": "validate", "conclusion": "success", "steps": [{"name":"Select and validate at most one catalog PR", "conclusion":"success"}]},
        {"name": "status", "conclusion": "success", "started_at":"2026-01-01T00:00:05Z", "completed_at":"2026-01-01T00:00:15Z",
         "steps": [{"name":"Revalidate and publish exact catalog status", "conclusion":"success"}]},
    ]}
    return Fake({
        P + f"/commits/{HEAD}/statuses?per_page=100": [st],
        P + "/actions/workflows/catalog.yml": {"id": 6, "path":".github/workflows/catalog.yml", "state":"active"},
        P + f"/actions/runs/{RUN}": {"id":RUN, "workflow_id":6, "path":".github/workflows/catalog.yml", "head_branch":"main",
                                    "head_sha":BASE, "event":"workflow_dispatch", "status":"completed", "conclusion":"success",
                                    "run_attempt":1, "check_suite_id":7},
        P + "/check-suites/7": {"app":{"id":APP,"slug":"github-actions"}, "head_sha":BASE, "status":"completed","conclusion":"success"},
        P + f"/actions/runs/{RUN}/jobs": jobs,
    })


class OwnerTests(unittest.TestCase):
    def test_exact_status_app_run_and_job_provenance(self):
        self.assertEqual(owner.verify_exact_status(status_fixture(), 1, HEAD, BASE, APP), RUN)

    def test_latest_red_wrong_actor_stale_description_or_forged_url(self):
        path = P + f"/commits/{HEAD}/statuses?per_page=100"
        for update in ({"state":"failure"}, {"creator":{"login":"untrusted"}}, {"description":"Validated other PR"},
                       {"target_url":"https://evil.example/run/345"}, {"created_at":"2026-01-01T00:01:00Z"}):
            api = status_fixture()
            original = api.values[path][0]
            api.values[path] = [{**original, **update}, original]
            with self.subTest(update=update), self.assertRaises(v.Invalid):
                owner.verify_exact_status(api, 1, HEAD, BASE, APP)

    def test_spoof_run_event_source_app_and_job(self):
        for path, update in (
            (P + f"/actions/runs/{RUN}", {"head_sha":HEAD}),
            (P + f"/actions/runs/{RUN}", {"head_branch":"fork"}),
            (P + f"/actions/runs/{RUN}", {"event":"pull_request"}),
            (P + f"/actions/runs/{RUN}", {"run_attempt":2}),
            (P + "/check-suites/7", {"app":{"id":999,"slug":"other"}}),
            (P + f"/actions/runs/{RUN}/jobs", {"total_count":1}),
        ):
            api = status_fixture()
            api.values[path].update(update)
            with self.subTest(path=path, update=update), self.assertRaises(v.Invalid):
                owner.verify_exact_status(api, 1, HEAD, BASE, APP)

    def test_dry_run_exact_apply_and_fail_closed(self):
        api = Fake({})
        with patch.object(owner, "owner_identity"), patch.object(owner, "verify_trusted_source", return_value=b"trusted"), \
             patch.object(v, "validate_pr") as validate, patch.object(v, "require_strict_rules") as rules, \
             patch.object(owner, "verify_exact_status", return_value=RUN) as status, patch.object(owner, "check_live_pr"):
            self.assertIsNone(owner.admit(api, 1, HEAD, BASE, RULE, APP, "Owner", 1))
            api.merge.assert_not_called()
            self.assertEqual(owner.admit(api, 1, HEAD, BASE, RULE, APP, "Owner", 1, True), RESULT)
            api.merge.assert_called_once_with(1, HEAD)
            self.assertEqual(validate.call_count, 4)
            self.assertEqual(rules.call_count, 4)
            self.assertEqual(status.call_count, 4)
            api.merge.reset_mock()
            rules.side_effect = v.RuleRefusal("E_RULE_BYPASS_METADATA_UNAVAILABLE")
            with self.assertRaises(v.RuleRefusal):
                owner.admit(api, 1, HEAD, BASE, RULE, APP, "Owner", 1, True)
            api.merge.assert_not_called()

    def test_owner_wrong_identity_and_stale_live_base(self):
        api = Fake({"/user":{"login":"Other","id":2}})
        with self.assertRaises(v.Invalid):
            owner.owner_identity(api, "Owner", 1)
        api = Fake({P + "/pulls/1":{"state":"open","draft":False,"head":{"sha":HEAD},"base":{"sha":BASE}},
                    P + "/git/ref/heads/main":{"object":{"sha":HEAD}}})
        with self.assertRaises(v.Invalid):
            owner.check_live_pr(api, 1, HEAD, BASE)

    def test_owner_trusted_source_byte_mismatch_fails_before_merge(self):
        import hashlib
        files = {"scripts/owner_merge.py":b"trusted owner", "scripts/validate_catalog.py":b"trusted validator",
                 ".github/workflows/catalog.yml":b"trusted workflow", v.CATALOG:b"trusted catalog"}
        class Root:
            def __truediv__(self, path):
                return Mock(read_bytes=Mock(return_value=files[path]))
        def gitblob(raw):
            return hashlib.sha1(f"blob {len(raw)}".encode()+b"\0"+raw).hexdigest()
        expected = {p:gitblob(raw) for p,raw in files.items()}
        api = Fake({P + "/git/ref/heads/main":{"ref":"refs/heads/main","object":{"sha":BASE}},
                    P + f"/git/commits/{BASE}":{"sha":BASE,"tree":{"sha":HEAD}}})
        with patch.object(v, "tree_file", side_effect=lambda _a,_r,_t,parts:expected["/".join(parts)]):
            self.assertEqual(owner.verify_trusted_source(api, BASE, Root()), files[v.CATALOG])
            files["scripts/validate_catalog.py"] = b"untrusted"
            with self.assertRaises(v.Invalid):
                owner.verify_trusted_source(api, BASE, Root())
        api.merge.assert_not_called()

    def test_owner_native_wire_exact_sha_and_no_token_extraction(self):
        api = object.__new__(owner.OwnerGh)
        api.gh = "/fixture/gh"
        reply = (0, json.dumps({"merged":True,"sha":RESULT}).encode())
        with patch.object(owner, "bounded_gh", return_value=reply) as call:
            self.assertEqual(api.merge(1, HEAD), RESULT)
            args, payload, _env = call.call_args.args
            self.assertEqual(args, ["/fixture/gh","api","--hostname","github.com","--method","PUT",f"repos/{v.REPO}/pulls/1/merge","--input","-"])
            self.assertEqual(json.loads(payload), {"sha":HEAD,"merge_method":"merge"})
            self.assertNotIn("token", " ".join(args))
        with patch.object(owner, "bounded_gh") as call:
            with self.assertRaises(v.Invalid):
                api._request("/repos/elsewhere/repo/pulls/1/merge","PUT",{})
            call.assert_not_called()


    def test_bounded_child_stdout_stderr_and_timeout(self):
        import os
        import sys
        real_popen = owner.subprocess.Popen
        children = []
        def track(*args, **kwargs):
            child = real_popen(*args, **kwargs)
            children.append(child)
            return child
        def run(code, timeout=2.0):
            return owner.bounded_gh([sys.executable, "-I", "-B", "-c", code], None, dict(os.environ),
                                    timeout=timeout, stdout_cap=32, stderr_cap=16)
        with patch.object(owner.subprocess, "Popen", side_effect=track):
            self.assertEqual(run("import sys;sys.stdout.buffer.write(b'abc');sys.stderr.buffer.write(b'x')"), (0,b"abc"))
            self.assertEqual(run("import sys;sys.stdout.buffer.write(b'x'*32);sys.stderr.buffer.write(b'y'*16)"), (0,b"x"*32))
            for code in ("import sys;sys.stdout.buffer.write(b'secret-body'*4)",
                         "import sys;sys.stderr.buffer.write(b'secret-error'*2)"):
                with self.subTest(code=code), self.assertRaises(v.ApiUnavailable) as refused:
                    run(code)
                self.assertNotIn("secret", str(refused.exception))
            with self.assertRaises(v.ApiUnavailable) as refused:
                run("import time;time.sleep(2)", timeout=0.05)
            self.assertNotIn("sleep", str(refused.exception))
        self.assertEqual(len(children), 5)
        for child in children:
            self.assertIsNotNone(child.poll())
            self.assertTrue(child.stdout.closed and child.stderr.closed)
