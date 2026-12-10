"""OS-level isolation (osbox.py) and the environment broker's compose policy
(composeenv.py). Synthetic files and sockets only; no Docker daemon needed."""
from __future__ import annotations

import importlib.util
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from tests.controller import fixtures  # noqa: F401  (puts scripts/ on sys.path)
from factory_lib import composeenv, osbox  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless(osbox.available(), "sandbox-exec (macOS) not available")
class SeatbeltProfileTests(unittest.TestCase):
    def setUp(self):
        # Outside /tmp and /var/folders, which the profile allows for tools.
        self.t = Path(tempfile.mkdtemp(prefix="factory-osbox-", dir=Path.home() / "Library" / "Caches"))
        self.home = self.t / "home"
        (self.home / ".ssh").mkdir(parents=True)
        (self.home / ".ssh" / "id_rsa").write_text("FAKE-KEY\n")
        (self.home / ".npmrc").write_text("registry=x\n")
        self.wt = self.t / "worktrees" / "RUN"
        self.wt.mkdir(parents=True)
        self.outside = self.t / "outside"
        self.outside.mkdir()

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def run_in_box(self, code: str, **kw) -> subprocess.CompletedProcess:
        argv = osbox.wrap([sys.executable, "-I", "-c", code], [self.wt], home=str(self.home), **kw)
        return subprocess.run(argv, capture_output=True, text=True, timeout=60)

    def test_writes_only_inside_the_run(self):
        ok = self.run_in_box(f"open({str(self.wt / 'a.txt')!r}, 'w').write('x')")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        bad = self.run_in_box(f"open({str(self.outside / 'b.txt')!r}, 'w').write('x')")
        self.assertNotEqual(bad.returncode, 0)
        self.assertFalse((self.outside / "b.txt").exists())

    def test_credentials_unreadable_build_credentials_readable_by_default(self):
        key = self.run_in_box(f"print(open({str(self.home / '.ssh' / 'id_rsa')!r}).read())")
        self.assertNotEqual(key.returncode, 0)
        self.assertNotIn("FAKE-KEY", key.stdout)
        npmrc = self.run_in_box(f"print(open({str(self.home / '.npmrc')!r}).read())")
        self.assertEqual(npmrc.returncode, 0, npmrc.stderr)
        hidden = self.run_in_box(f"print(open({str(self.home / '.npmrc')!r}).read())",
                                 isolation={"hide_build_credentials": True})
        self.assertNotEqual(hidden.returncode, 0)

    def test_docker_socket_unreachable_unless_the_repository_opts_in(self):
        sock_dir = self.home / ".docker" / "run"
        sock_dir.mkdir(parents=True)
        path = str(sock_dir / "docker.sock")
        if len(path) > 100:
            self.skipTest("socket path too long for AF_UNIX")
        server = socket.socket(socket.AF_UNIX)
        server.bind(path)
        server.listen(4)
        threading.Thread(target=lambda: [server.accept() for _ in range(4)], daemon=True).start()
        code = f"import socket; s = socket.socket(socket.AF_UNIX); s.connect({path!r}); print('connected')"
        try:
            denied = self.run_in_box(code)
            self.assertNotIn("connected", denied.stdout)
            allowed = self.run_in_box(code, docker=True)
            self.assertIn("connected", allowed.stdout, allowed.stderr)
        finally:
            server.close()

    def test_network_is_open(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        def serve():
            try:
                conn, _ = server.accept()
                conn.close()
            except OSError:
                pass
        threading.Thread(target=serve, daemon=True).start()
        try:
            out = self.run_in_box(f"import socket; socket.create_connection(('127.0.0.1', {port}), 5); print('ok')")
            self.assertIn("ok", out.stdout, out.stderr)
        finally:
            server.close()


class SharedPolicyTests(unittest.TestCase):
    def test_guard_blocks_every_os_level_credential_path(self):
        spec = importlib.util.spec_from_file_location("hook_policy", ROOT / ".claude" / "hooks" / "policy.py")
        P = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(P)
        guarded = {p.lower() for p in P.HOME_SECRET_PATHS}
        for rel in osbox.CREDENTIALS + osbox.BUILD_CREDENTIALS:
            low = rel.lower()
            self.assertTrue(any(low == g or low.startswith(g + "/") for g in guarded), rel)

    def test_safe_env_drops_secrets_and_keeps_tooling(self):
        env = {"PATH": "/bin", "JAVA_HOME": "/jdk", "GITHUB_TOKEN": "x", "NPM_TOKEN": "x", "AWS_PROFILE": "p",
               "DB_PASSWORD": "x", "SSH_AUTH_SOCK": "/s", "ANTHROPIC_API_KEY": "k", "HOME": "/h"}
        out = osbox.safe_env(env, keep=osbox.AGENT_AUTH_ENV)
        self.assertEqual(set(out), {"PATH", "JAVA_HOME", "ANTHROPIC_API_KEY", "HOME"})
        self.assertNotIn("ANTHROPIC_API_KEY", osbox.safe_env(env))


class ComposePolicyTests(unittest.TestCase):
    WT = "/w/worktrees/RUN/svc"
    PROJECT = "factory-run-svc"

    def check(self, config):
        return composeenv.validate(config, [self.WT], self.PROJECT)

    def svc(self, **extra):
        return {"services": {"db": {"image": "postgres:16", **extra}},
                "networks": {"default": {"name": f"{self.PROJECT}_default"}}}

    def test_ordinary_test_environment_is_accepted(self):
        cfg = self.svc(volumes=[{"type": "volume", "source": "data", "target": "/var/lib/postgresql/data"},
                                {"type": "bind", "source": f"{self.WT}/docker/init.sql", "target": "/init.sql"}],
                       ports=[{"target": 5432, "published": "5432", "host_ip": ""}],
                       build={"context": f"{self.WT}/docker", "dockerfile": "Dockerfile"},
                       env_file=[{"path": f"{self.WT}/.env.test"}])
        cfg["volumes"] = {"data": {"name": f"{self.PROJECT}_data"}}
        self.assertEqual(self.check(cfg), [])

    def test_escapes_are_refused(self):
        bad = {
            "privileged": self.svc(privileged=True),
            "capability": self.svc(cap_add=["SYS_ADMIN"]),
            "device": self.svc(devices=["/dev/kvm"]),
            "host network": self.svc(network_mode="host"),
            "host pid": self.svc(pid="host"),
            "other container ns": self.svc(network_mode="container:devdb"),
            "unconfined": self.svc(security_opt=["seccomp=unconfined"]),
            "docker socket": self.svc(volumes=[{"type": "bind", "source": "/var/run/docker.sock",
                                                "target": "/var/run/docker.sock"}]),
            "home mount": self.svc(volumes=[{"type": "bind", "source": "/Users/dev", "target": "/h"}]),
            "traversal mount": self.svc(volumes=[{"type": "bind", "source": f"{self.WT}/../../other",
                                                  "target": "/o"}]),
            "build outside": self.svc(build={"context": "/Users/dev"}),
            "ssh agent": self.svc(build={"context": self.WT, "ssh": ["default"]}),
            "env_file outside": self.svc(env_file=[{"path": "/Users/dev/.aws/credentials"}]),
            "volumes_from": self.svc(volumes_from=["container:devdb"]),
            "provider": self.svc(provider={"type": "model"}),
        }
        for label, cfg in bad.items():
            with self.subTest(label):
                self.assertTrue(self.check(cfg), label)
        ext = self.svc()
        ext["networks"] = {"shared": {"external": True, "name": "devnet"}}
        self.assertTrue(self.check(ext))
        vol = self.svc()
        vol["volumes"] = {"pg": {"name": "developer_pgdata"}}
        self.assertTrue(self.check(vol))
        sec = self.svc()
        sec["secrets"] = {"k": {"file": "/Users/dev/.ssh/id_rsa"}}
        self.assertTrue(self.check(sec))

    def test_normalize_binds_ports_to_localhost_and_scopes_names(self):
        cfg = self.svc(container_name="postgres", ports=[{"target": 5432, "published": "5432", "host_ip": ""}],
                       labels=["team=x"])
        out = composeenv.normalize(cfg, "RUN", "svc", self.PROJECT)
        db = out["services"]["db"]
        self.assertNotIn("container_name", db)
        self.assertEqual(db["ports"][0]["host_ip"], "127.0.0.1")
        self.assertEqual(db["labels"], {"team": "x", "factory.run": "RUN", "factory.repo": "svc"})
        self.assertEqual(out["name"], self.PROJECT)
        self.assertEqual(cfg["services"]["db"]["container_name"], "postgres")   # input untouched

    def test_broker_uses_a_minimal_environment(self):
        planted = {"HTTPS_PROXY": "http://127.0.0.1:9", "ALL_PROXY": "socks5://127.0.0.1:9", "GITHUB_TOKEN": "x",
                   "FACTORY_AGENT_ROLE": "implementer", "JAVA_TOOL_OPTIONS": "-javaagent:x"}
        old = {k: os.environ.get(k) for k in planted}
        os.environ.update(planted)
        try:
            env = composeenv._docker_env(None)
        finally:
            for k, v in old.items():
                os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
        self.assertFalse(set(planted) & set(env))
        self.assertIn("PATH", env)

    def test_project_names_are_run_scoped_and_valid(self):
        self.assertEqual(composeenv.project_name("20261127-095117-SBX-2-bee2", "sbx-api"),
                         "factory-20261127-095117-sbx-2-bee2-sbx-api")


if __name__ == "__main__":
    unittest.main()
