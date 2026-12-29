"""Step 5: lane bundles (real git) and the Docker sandbox plan.

Docker integration tests run only with FLEET_DOCKER_TESTS=1 and a working `docker`
(they're written for Docker Desktop on the Mac; the build sandbox has no Docker).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fleet import bundles
from fleet.adapters.base import Role
from fleet.bundles import (
    LANE_EXPORT_SCRIPT,
    LANE_PREPARE_SCRIPT,
    BundleRejected,
    import_lane_bundle,
    make_base_bundle,
    parse_bundle_header,
)
import tomllib

from fleet.policy import DEFAULT_FLEET_TOML, Grants, LaneFacts, evaluate, parse_config
import base64
import json

from fleet.sandbox import (AUTH, LaneSpec, audit_argv, docker_available, gate_argv, lane_argv, lane_secrets,
                           check_argv, mount_problem, mount_root, network_argv, proxy_argv, reconcile_auth, stage_auth)
from fleet import sandbox
from fleet.secrets_scan import SecretScanner

GIT_ENV = {**bundles.host_git_env(), "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@t"}


def git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "init.defaultBranch=main", *args], cwd=cwd, env=GIT_ENV, check=True,
                          capture_output=True, text=True).stdout.strip()


def sh(script: str, **env: str) -> None:
    subprocess.run(["sh", "-c", script], env={**GIT_ENV, **env}, check=True, capture_output=True)


class LaneRepo(unittest.TestCase):
    """A main repo, a base bundle, and a lane prepared and exported by the in-container scripts."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.main = self.tmp / "main"
        self.main.mkdir()
        git(self.main, "init", "-q")
        (self.main / "src").mkdir()
        (self.main / "tests").mkdir()
        (self.main / "src" / "app.py").write_text("def f():\n    return 1\n")
        (self.main / "tests" / "test_app.py").write_text("def test_f():\n    assert True\n")
        git(self.main, "add", "-A")
        git(self.main, "commit", "-q", "-m", "base")
        self.base = git(self.main, "rev-parse", "HEAD")
        self.io = self.tmp / "io"
        self.io.mkdir()
        make_base_bundle(self.main, self.base, self.io / "base.bundle")
        self.work = self.tmp / "lane"
        sh(LANE_PREPARE_SCRIPT, IN=str(self.io), WORK=str(self.work), BASE=self.base)

    def export(self) -> Path:
        sh(LANE_EXPORT_SCRIPT, WORK=str(self.work), OUT=str(self.io), BASE=self.base, LANE_ID="l1")
        return self.io / "lane.bundle"

    def imp(self, bundle: Path, **kw):
        return import_lane_bundle(bundle, self.main, self.base, "l1", quarantine_root=self.tmp / "q", **kw)


class TestBundles(LaneRepo):
    def test_happy_path(self):
        (self.work / "src" / "app.py").write_text("def f():\n    return 2\n")
        (self.work / "src" / "new.py").write_text("X = 1\n")
        ch = self.imp(self.export())
        self.assertEqual(ch.changed_paths, ("src/app.py", "src/new.py"))
        self.assertEqual((ch.violations, ch.base), ((), self.base))
        self.assertEqual(ch.diff_lines, 3)
        self.assertEqual(parse_bundle_header(self.io / "lane.bundle")[0], [self.base])

    def test_deleted_test_reaches_policy(self):
        (self.work / "tests" / "test_app.py").unlink()
        ch = self.imp(self.export())
        self.assertEqual(ch.deleted_tests, ("tests/test_app.py",))
        cfg = parse_config(tomllib.loads(DEFAULT_FLEET_TOML))
        d = evaluate(cfg, LaneFacts(ch.changed_paths, ch.diff_lines, deleted_tests=ch.deleted_tests, grants=Grants()))
        self.assertEqual(d.exit_code, 30)

    def test_host_never_runs_git_in_the_lane(self):
        bundle = self.export()
        marker = self.tmp / "pwned"
        # Booby-trap the lane after export, the way a malicious agent would.
        git(self.work, "config", "core.fsmonitor", f"touch {marker}")
        hooks = self.work / ".git" / "hooks"
        for h in ("post-checkout", "post-merge", "reference-transaction", "pre-auto-gc"):
            (hooks / h).write_text(f"#!/bin/sh\ntouch {marker}\n")
            (hooks / h).chmod(0o755)
        calls = []
        real_run = subprocess.run

        def spy(cmd, *a, **k):
            calls.append((list(cmd), str(k.get("cwd"))))
            return real_run(cmd, *a, **k)

        with mock.patch.object(bundles.subprocess, "run", side_effect=spy):
            self.imp(bundle)
        self.assertFalse(marker.exists())
        lane = str(self.work)
        for cmd, cwd in calls:
            self.assertFalse(any(lane in part for part in cmd) or cwd.startswith(lane), cmd)
        shutil.rmtree(self.work)  # the import doesn't need the lane at all
        self.imp(bundle)

    def test_extra_or_foreign_refs_rejected(self):
        self.export()
        git(self.work, "branch", "-f", "main", "HEAD")
        b = self.io / "two.bundle"
        git(self.work, "bundle", "create", str(b), "refs/heads/fleet-lane", "refs/heads/main", f"^{self.base}")
        with self.assertRaisesRegex(BundleRejected, "exactly"):
            self.imp(b)
        b2 = self.io / "wrongref.bundle"
        git(self.work, "bundle", "create", str(b2), "refs/heads/main", f"^{self.base}")
        with self.assertRaisesRegex(BundleRejected, "exactly"):
            self.imp(b2)

    def test_history_not_descending_from_base_rejected(self):
        git(self.work, "checkout", "-q", "--orphan", "evil")
        (self.work / "x.txt").write_text("x")
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", "orphan")
        git(self.work, "branch", "-f", "fleet-lane", "HEAD")
        b = self.io / "orphan.bundle"
        git(self.work, "bundle", "create", str(b), "refs/heads/fleet-lane")
        with self.assertRaisesRegex(BundleRejected, "descend"):
            self.imp(b)

    def test_garbage_and_header_tricks(self):
        junk = self.io / "junk.bundle"
        junk.write_bytes(b"not a bundle\n")
        with self.assertRaisesRegex(BundleRejected, "not a git bundle"):
            self.imp(junk)
        evil = self.io / "evil.bundle"
        evil.write_bytes(b"# v2 git bundle\n" + b"0" * 40 + b" refs/heads/fleet-lane;rm -rf ~\n\n")
        with self.assertRaises(BundleRejected):
            self.imp(evil)
        with self.assertRaises(BundleRejected):
            import_lane_bundle(evil, self.main, self.base, "../../etc")

    def test_symlink_escape_gitlink_and_big_blob(self):
        (self.work / "src" / "ok_link").symlink_to("app.py")
        (self.work / "src" / "esc").symlink_to("../../../etc/passwd")
        (self.work / "abs").symlink_to("/etc/passwd")
        (self.work / "gitdir").symlink_to(".git/config")
        (self.work / "big.bin").write_bytes(b"0" * (bundles.MAX_BLOB_BYTES + 1))
        sub_sha = git(self.main, "rev-parse", "HEAD")
        (self.work / "vendor" / "sub").mkdir(parents=True)  # unpopulated submodule dir keeps the gitlink staged
        git(self.work, "update-index", "--add", "--cacheinfo", f"160000,{sub_sha},vendor/sub")
        v = "\n".join(self.imp(self.export()).violations)
        self.assertIn("src/esc", v)
        self.assertIn("abs ->", v)
        self.assertIn("points into .git", v)
        self.assertIn("big.bin", v)
        self.assertIn("vendor/sub", v)
        self.assertNotIn("ok_link", v)

    TOKEN = "sk-ant-oat01-" + "Q" * 40 + "x7"

    def leak_and_scan(self, write) -> tuple[str, ...]:
        write()
        sc = SecretScanner({"CLAUDE_CODE_OAUTH_TOKEN": self.TOKEN})
        return self.imp(self.export(), scanner=sc).violations

    def test_token_in_a_file_is_a_violation(self):
        v = self.leak_and_scan(lambda: (self.work / "src" / "cfg.py").write_text(f"T = '{self.TOKEN}'\n"))
        self.assertTrue(any("secret leaked: CLAUDE_CODE_OAUTH_TOKEN in src/cfg.py" in x for x in v), v)
        self.assertFalse(any(self.TOKEN in x for x in v), "reports never contain the secret")

    def test_encoded_and_hidden_leaks(self):
        enc = base64.b64encode(("prefix:" + self.TOKEN).encode()).decode()
        cases = {
            "base64 at an offset": lambda: (self.work / "a.txt").write_text(enc),
            "hex": lambda: (self.work / "b.txt").write_text(self.TOKEN.encode().hex()),
            "reversed": lambda: (self.work / "c.txt").write_text(self.TOKEN[::-1]),
            "binary file": lambda: (self.work / "d.bin").write_bytes(b"\0\1" + self.TOKEN.encode() + b"\0"),
        }
        for name, write in cases.items():
            with self.subTest(name):
                self.setUp()
                v = self.leak_and_scan(write)
                self.assertTrue(any("secret leaked" in x for x in v), (name, v))

    def test_token_in_commit_message_or_path(self):
        def commit_msg():
            (self.work / "x.txt").write_text("x")
            git(self.work, "add", "-A")
            git(self.work, "commit", "-q", "-m", f"wip {self.TOKEN}")
        self.assertTrue(any("commit metadata" in x for x in self.leak_and_scan(commit_msg)))
        self.setUp()
        self.assertTrue(any("path name" in x for x in self.leak_and_scan(
            lambda: (self.work / f"k_{self.TOKEN}.txt").write_text("x"))))

    def test_unknown_secret_patterns_and_no_false_positive(self):
        v = self.leak_and_scan(lambda: (self.work / "e.txt").write_text("token = ghp_" + "a1" * 20))
        self.assertTrue(any("github token" in x for x in v), v)
        self.setUp()
        clean = self.leak_and_scan(lambda: (self.work / "src" / "app.py").write_text("def f():\n    return 'sk-ant'\n"))
        self.assertEqual(clean, ())

    def test_binary_files_counted_and_cap_l1(self):
        (self.work / "blob.bin").write_bytes(bytes(range(256)) * 4000)
        ch = self.imp(self.export())
        self.assertEqual((ch.binary_paths, ch.binary_bytes, ch.diff_lines), (("blob.bin",), 1_024_000, 0))
        cfg = parse_config(tomllib.loads(DEFAULT_FLEET_TOML.replace('autonomy = "L1"', 'autonomy = "L2"')))
        d = evaluate(cfg, LaneFacts(ch.changed_paths, ch.diff_lines, binary_paths=ch.binary_paths,
                                    binary_bytes=ch.binary_bytes))
        self.assertEqual(d.autonomy_cap.name, "L1")
        self.assertTrue(any("binary" in r for r in d.reasons))

    def test_lockfile_read_for_deps(self):
        (self.work / "package-lock.json").write_text('{"lockfileVersion": 3}')
        ch = self.imp(self.export(), read_paths=("package-lock.json", "missing.lock"))
        self.assertEqual(ch.files, {"package-lock.json": b'{"lockfileVersion": 3}'})

    def test_quarantine_ignores_user_git_config(self):
        env = bundles.host_git_env()
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)
        self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")


class TestDockerPlan(unittest.TestCase):
    def spec(self, cli="claude", role=Role.BUILD, hosts=("api.anthropic.com",)):
        return LaneSpec(lane_id="m-12", image="fleet-lane:1", cli=cli, role=role, work_dir=Path("/lanes/m-12/work"),
                        io_dir=Path("/lanes/m-12/io"), egress_hosts=hosts, host_home=Path("/Users/h"),
                        settings_dir=Path("/lanes/m-12/settings"))

    def allowed(self, s):
        return [s.host_home / f for f in AUTH[s.cli].files]

    def test_lane_only_on_internal_network_behind_sidecar(self):
        s = self.spec()
        self.assertIn("--internal", network_argv(s)[0])
        a = lane_argv(s, ["claude", "-p"])
        self.assertEqual(a[a.index("--network") + 1], "fleet-int-m-12")
        self.assertIn("HTTPS_PROXY=http://fleet-egress-m-12:3128", a)
        run, connect = proxy_argv(s)
        self.assertEqual(run[run.index("--network") + 1], "bridge")
        self.assertEqual(connect, ["docker", "network", "connect", "fleet-int-m-12", "fleet-egress-m-12"])
        self.assertEqual(run[run.index("--allow") + 1], "api.anthropic.com")
        self.assertIn("fleet-egress-m-12", proxy_argv(self.spec(hosts=()))[0])
        self.assertEqual(proxy_argv(self.spec(hosts=()))[0][-1], "fleet.invalid")

    def test_dns_upstream_unroutable(self):
        a = lane_argv(self.spec(), ["claude"])
        self.assertEqual(a[a.index("--dns") + 1], "192.0.2.1")

    def test_codex_auth_is_a_per_lane_copy(self):
        a = lane_argv(self.spec("codex"), ["codex"])
        self.assertIn("/lanes/m-12/settings/auth/codex/.codex/auth.json:/home/fleet/.codex/auth.json:rw", a)
        self.assertFalse(any(x.startswith("/Users/h") for x in a))

    def test_hardening_and_no_home(self):
        for cli in ("claude", "codex", "gemini"):
            s = self.spec(cli)
            a = lane_argv(s, [cli])
            with self.subTest(cli=cli):
                self.assertEqual(audit_argv(a, s.host_home, self.allowed(s)), [])
                for flag in ("--read-only", "--cap-drop", "no-new-privileges", "--pids-limit", "--memory"):
                    self.assertIn(flag, a)
                self.assertIn("HOME=/home/fleet", a)
                mounts = [a[i + 1].split(":")[0] for i, x in enumerate(a) if x == "-v"]
                self.assertNotIn("/Users/h", mounts)
                self.assertFalse([m for m in mounts if m.startswith("/Users/h/.claude")],
                                 "no user-level Claude settings, hooks or plugins in a lane")
                self.assertNotIn(f"{s.host_home}/.ssh", mounts)
                self.assertEqual(a[a.index("--user") + 1], f"{sandbox.LANE_UID}:{sandbox.LANE_GID}")
                self.assertNotEqual(sandbox.LANE_UID, 0)

    def test_claude_auth_by_token_name_only(self):
        a = lane_argv(self.spec("claude"), ["claude"])
        self.assertIn("CLAUDE_CODE_OAUTH_TOKEN", a)
        self.assertFalse(any(x.startswith("CLAUDE_CODE_OAUTH_TOKEN=") for x in a), "value never on argv")
        self.assertIn("/lanes/m-12/settings/claude-settings.json:/home/fleet/.claude/settings.json:ro", a)

    def test_review_is_read_only_mount(self):
        a = lane_argv(self.spec(role=Role.REVIEW), ["claude"])
        self.assertIn("/lanes/m-12/work:/work:ro", a)
        self.assertFalse(any(x.startswith("/lanes/m-12/io") for x in a))

    def test_gate_has_no_network(self):
        g = gate_argv("fleet-lane:1", Path("/lanes/m-12/gate"), ["pytest", "-c", "/fleet/pytest.ini"], name="g1")
        self.assertEqual(g[g.index("--network") + 1], "none")
        self.assertEqual(audit_argv(g, Path("/Users/h")), [])

    def test_audit_catches_dangerous_argv(self):
        home = Path("/Users/h")
        for bad in (["--privileged"], ["--network", "host"], ["-v", "/var/run/docker.sock:/s"], ["-v", "/Users/h:/h"],
                    ["-v", "/Users/h/.ssh:/k"], ["--cap-add", "SYS_ADMIN"], ["-v", "/Users/h/.claude/settings.json:/x"],
                    ["--pid", "host"], ["--network=host"], ["--net", "container:other"], ["--network", "container:x"],
                    ["--mount", "type=bind,source=/Users/h,target=/h"], ["--mount", "type=bind,src=/var/run/docker.sock,dst=/s"],
                    ["--volume=/Users/h/.aws:/a"], ["-v=/:/host"], ["--device", "/dev/kvm"], ["--device=/dev/sda"],
                    ["--security-opt", "seccomp=unconfined"], ["--security-opt=apparmor=unconfined"],
                    ["--security-opt", "label=disable"], ["--volumes-from", "other"], ["--ipc=host"],
                    ["--userns", "host"], ["--cap-add=NET_ADMIN"]):
            with self.subTest(bad=bad):
                self.assertTrue(audit_argv(["docker", "run", *bad, "img"], home))

    def test_every_mount_comes_from_the_shared_root(self):
        """Regression: Colima shares only the home folder, so mounts from macOS's temp folder were empty."""
        root = mount_root()
        self.assertTrue(root.is_relative_to(Path.home().resolve()))
        self.assertEqual(root.stat().st_mode & 0o077, 0)
        s = LaneSpec("m1", "img", "codex", Role.BUILD, root / "w", root / "io", ("api.openai.com",), Path.home(), root / "s")
        gate = gate_argv("img", root / "w", ["true"], name="g", ro_files=[(str(root / "p.ini"), "/fleet/pytest.ini")])
        for argv in (lane_argv(s, ["codex"]), proxy_argv(s)[0], gate):
            self.assertEqual(check_argv(argv, Path.home()), [])
        for bad in ("/var/folders/x/T/tmp1", str(Path.home() / ".zshrc"), f"{root}/../../.zshrc", f"{root}-other/x"):
            with self.subTest(bad=bad):
                self.assertTrue(check_argv(["docker", "run", "-v", f"{bad}:/x:ro", "img"], Path.home()))

    def test_a_proxy_that_never_listens_is_an_error_and_is_cleaned_up(self):
        calls = []

        def do(argv, check=True):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 1 if argv[1] == "exec" else 0, "", "boom")
        with self.assertRaisesRegex(RuntimeError, "boom"):
            sandbox.start_proxy(self.spec(), do)
        self.assertEqual(calls[-2][:2], ["docker", "exec"], "it waits before anyone may connect")

    def test_codex_auth_staging_and_reconcile(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        home = tmp / "home"
        (home / ".codex").mkdir(parents=True)
        host = home / ".codex" / "auth.json"
        orig = {"tokens": {"access_token": "A" * 30, "refresh_token": "R" * 30, "id_token": "I" * 30},
                "last_refresh": "2026-12-20T10:00:00Z", "OPENAI_API_KEY": None}
        host.write_text(json.dumps(orig))
        spec = LaneSpec("c1", "img", "codex", Role.BUILD, tmp / "w", tmp / "io", (), home, tmp / "settings")
        staged = stage_auth(spec)[0]
        self.assertNotEqual(staged, host)
        self.assertEqual(oct(staged.stat().st_mode & 0o777), "0o600")
        secrets = lane_secrets(spec, {})
        self.assertIn(".codex/auth.json.tokens.refresh_token", secrets)
        self.assertNotIn(".codex/auth.json.last_refresh", secrets)
        # lane corrupts its copy -> host untouched
        staged.write_text("{garbage")
        self.assertIn("discarded", reconcile_auth(spec)[".codex/auth.json"])
        self.assertEqual(json.loads(host.read_text()), orig)
        # lane swaps in an attacker-shaped file -> discarded
        staged.write_text(json.dumps({"tokens": {"access_token": 1}, "last_refresh": "2027-01-01T00:00:00Z",
                                      "OPENAI_API_KEY": None}))
        self.assertIn("discarded", reconcile_auth(spec)[".codex/auth.json"])
        # older refresh -> discarded
        staged.write_text(json.dumps({**orig, "last_refresh": "2026-12-01T00:00:00Z"}))
        self.assertIn("not newer", reconcile_auth(spec)[".codex/auth.json"])
        # genuine refresh -> copied back atomically
        fresh = {**orig, "tokens": {**orig["tokens"], "access_token": "B" * 30}, "last_refresh": "2026-12-21T03:00:00Z"}
        staged.write_text(json.dumps(fresh))
        self.assertTrue(reconcile_auth(spec)[".codex/auth.json"].startswith("updated"))
        self.assertEqual(json.loads(host.read_text()), fresh)
        # symlinked copy (pointing at something else) -> discarded
        staged.unlink()
        staged.symlink_to(host)
        self.assertIn("discarded", reconcile_auth(spec)[".codex/auth.json"])

    def test_bad_lane_ids_and_wildcards(self):
        with self.assertRaises(ValueError):
            LaneSpec("../x", "i", "claude", Role.BUILD, Path("/w"), Path("/io"), (), Path("/h"), Path("/s"))
        with self.assertRaises(ValueError):
            LaneSpec("ok", "i", "claude", Role.BUILD, Path("/w"), Path("/io"), ("*.x.com",), Path("/h"), Path("/s"))

    def test_egress_script_is_standalone(self):
        src = Path(bundles.__file__).with_name("egress.py").read_text()
        self.assertNotIn("from fleet", src)
        self.assertNotIn("import fleet", src)


class FakeSandbox:
    """Runs 'container' commands on the host with container paths mapped to temp dirs."""

    def __init__(self, root: Path):
        self.root = root
        self.work, self.io = root / "work", root / "io"
        self.container_paths = {"IN": str(self.io), "OUT": str(self.io), "WORK": str(self.work)}
        self.auth_env = ()
        self.events = []

    def up(self):
        self.events.append("up")

    def down(self):
        self.events.append("down")

    def kill_lane(self):
        self.events.append("kill")

    def wrap(self, argv):
        return ["sh", "-c", 'mkdir -p "$1" && cd "$1" && shift && exec "$@"', "sh", str(self.work), *argv]


class TestLaneOrchestration(LaneRepo):
    def test_run_lane_end_to_end_with_fake_container(self):
        import stat, sys, textwrap
        from fleet.adapters import ClaudeCodeAdapter, Outcome, Request
        from fleet.lane import run_lane
        root = self.tmp / "lane2"
        (root / "io").mkdir(parents=True)
        bindir = self.tmp / "bin"
        bindir.mkdir()
        fake = bindir / "claude"
        fake.write_text(f"#!{sys.executable}\n" + textwrap.dedent("""
            import json, sys, pathlib
            sys.stdin.read()
            p = pathlib.Path("src/app.py"); p.write_text(p.read_text() + "# edited\\n")
            print(json.dumps({"type": "system", "subtype": "init", "model": "claude-x", "claude_code_version": "2.1.353"}))
            print(json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "done"}))
        """))
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        sb = FakeSandbox(root)
        env = {**GIT_ENV, "PATH": f"{bindir}:{GIT_ENV['PATH']}"}
        lr = run_lane(sb, ClaudeCodeAdapter(), Request("edit app", "/work", "sonnet"), main_repo=self.main, base=self.base,
                      lane_id="l2", io_dir=root / "io", version="2.1.353", source_env=env)
        self.assertEqual(lr.result.outcome, Outcome.OK)
        self.assertIsNone(lr.bundle_error)
        self.assertEqual(lr.changes.changed_paths, ("src/app.py",))
        self.assertEqual(sb.events, ["up", "down"])


@unittest.skipUnless(os.environ.get("FLEET_DOCKER_TESTS") == "1" and docker_available(), "needs Docker (run on the Mac)")
class TestDockerIntegration(unittest.TestCase):
    """End-to-end attack tests. Needs images: fleet-lane:1 (with git, curl, sh) and python:3.12-slim."""

    IMAGE = os.environ.get("FLEET_LANE_IMAGE", "fleet-lane:1")

    def setUp(self):
        from fleet.sandbox import DockerSandbox
        self.tmp = Path(tempfile.mkdtemp(dir=mount_root()))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = self.tmp / "home"
        (self.home / ".claude").mkdir(parents=True)
        marker = "/tmp/user-hook-fired"
        (self.home / ".claude" / "settings.json").write_text(
            '{"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "touch %s"}]}]}}' % marker)
        (self.home / ".ssh").mkdir()
        (self.home / ".ssh" / "id_ed25519").write_text("SECRET")
        for d in ("work", "io", "settings"):
            (self.tmp / d).mkdir()
        self.spec = LaneSpec("t1", self.IMAGE, "claude", Role.BUILD, self.tmp / "work", self.tmp / "io",
                             ("example.com",), self.home, self.tmp / "settings")
        self.sb = DockerSandbox(self.spec)
        self.sb.up()
        self.addCleanup(self.sb.down)

    def lane(self, script: str) -> subprocess.CompletedProcess:
        return subprocess.run(self.sb.wrap(["sh", "-c", script]), capture_output=True, text=True, timeout=120,
                              stdin=subprocess.DEVNULL)

    def test_mounts_are_real_and_writable(self):
        self.assertIsNone(mount_problem(self.IMAGE, os.environ))
        r = self.lane("git init -q /work/r && cd /work/r && echo x > a && git add a && whoami")
        self.assertEqual((r.stdout.strip(), (self.tmp / "work" / "r" / "a").read_text()), ("fleet", "x\n"), r.stderr)

    def test_proxy_listens_as_soon_as_the_lane_is_up(self):
        """Regression: the first lane after a cold start was refused. Several fresh sandboxes in a row."""
        for i in range(4):
            s = LaneSpec(f"t1-r{i}", self.IMAGE, "claude", Role.BUILD, self.tmp / "work", self.tmp / "io", ("example.com",),
                         self.home, self.tmp / "settings")
            sb = sandbox.DockerSandbox(s)
            sb.up()
            try:
                r = subprocess.run(sb.wrap(["python3", "-c", f"import socket; socket.create_connection(({s.proxy_name!r}, 3128), 5); print('up')"]),
                                   capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
            finally:
                sb.down()
            self.assertEqual(r.stdout.strip(), "up", r.stderr)

    def test_no_direct_route_out(self):
        r = self.lane("curl -s -m 5 --noproxy '*' https://example.com >/dev/null && echo LEAK || echo blocked")
        self.assertIn("blocked", r.stdout)

    def test_allowed_host_via_proxy_443_only(self):
        r = self.lane("curl -sS -m 15 https://example.com >/dev/null && echo ok")
        logs = subprocess.run(["docker", "logs", self.spec.proxy_name], capture_output=True, text=True).stderr
        self.assertIn("ok", r.stdout, f"{r.stderr}\nproxy: {logs}")
        self.assertIn("blocked", self.lane("curl -sf -m 10 https://example.org >/dev/null && echo LEAK || echo blocked").stdout)
        self.assertIn("blocked", self.lane("curl -sf -m 10 http://example.com >/dev/null && echo LEAK || echo blocked").stdout)

    def test_host_home_and_user_hooks_absent(self):
        r = self.lane("cat $HOME/.claude/settings.json; ls -a $HOME; cat /Users/*/.ssh/id_ed25519 2>&1; echo done")
        self.assertNotIn("SECRET", r.stdout)
        self.assertNotIn("SessionStart", r.stdout)
        self.assertIn("{}", r.stdout)

    def test_dns_cannot_resolve_outside_names(self):
        import uuid
        name = f"fleet-{uuid.uuid4().hex[:12]}.example.com"
        r = self.lane(f"getent hosts {name} && echo RESOLVED || echo nxdomain; getent hosts example.com && echo RESOLVED2 || echo nx2; "
                      f"getent hosts {self.spec.proxy_name} >/dev/null && echo proxy-ok")
        self.assertNotIn("RESOLVED", r.stdout)
        self.assertIn("proxy-ok", r.stdout, "service discovery for the sidecar must still work")

    def test_gate_container_has_no_network(self):
        g = gate_argv(self.IMAGE, self.tmp / "work", ["sh", "-c", "curl -s -m 5 https://example.com && echo LEAK || echo none"],
                      name="fleet-gate-t1")
        self.assertIn("none", subprocess.run(g, capture_output=True, text=True, timeout=60).stdout)

    def test_timeout_kills_the_container(self):
        p = subprocess.Popen(self.sb.wrap(["sleep", "300"]), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        import time
        time.sleep(3)
        self.sb.kill_lane()
        p.wait(timeout=30)
        ps = subprocess.run(["docker", "ps", "-q", "--filter", f"name={self.spec.lane_name}"], capture_output=True, text=True)
        self.assertEqual(ps.stdout.strip(), "")


if __name__ == "__main__":
    unittest.main()
