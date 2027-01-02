#!/usr/bin/env python3
"""Standalone checks for dev tools (CodeBuddy CLI + remote SSH dev server support).

Runnable with: .venv\\Scripts\\python.exe tests/test_dev_tools.py
Exit code 0 when every check passes.
"""

from __future__ import annotations

import asyncio
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import capabilities
import config as cfg
import process_supervisor as ps
import security
import tool_registry as tr
from tools import codebuddy_tools, context_tools, dev_server

_RESULTS: list[bool] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    _RESULTS.append(bool(cond))
    tag = "PASS" if cond else "FAIL"
    suffix = f" ({detail})" if detail else ""
    print(f"[{tag}] {name}{suffix}", flush=True)


def _expect_value_error(fn) -> bool:
    try:
        fn()
    except ValueError:
        return True
    return False


# ---------------------------------------------------------------------------
# 1. ProcessSupervisor.start_job with argv and stdin_data
# ---------------------------------------------------------------------------


async def _check_supervisor_argv_stdin(td: Path) -> None:
    sup = ps.ProcessSupervisor(logs_dir=td / "jobs", grace_seconds=0.5)
    try:
        payload_text = "hello-stdin-payload"
        script = "import sys; sys.stdout.write(sys.stdin.buffer.read().decode('utf-8'))"
        meta = sup.start_job(
            "echo should-not-run $(echo BAD)",
            argv=[sys.executable, "-c", script],
            stdin_data=payload_text.encode("utf-8"),
            cwd=str(td),
            label="argv_stdin",
            hard_timeout=15,
            check_security=False,
        )
        snap = await sup.wait_job_async(meta["id"], timeout=10.0)
        check(
            "SUP: argv + stdin_data job succeeds and echoes stdin",
            snap is not None
            and snap["status"] == "succeeded"
            and snap["exit_code"] == 0
            and snap["stdout"] == payload_text,
            repr(snap and snap.get("stdout")),
        )
        log_path = Path(meta["log_file"])
        check(
            "SUP: job log captures argv output",
            log_path.is_file() and payload_text in log_path.read_text(encoding="utf-8"),
        )

        # Invalid argv / stdin_data are rejected before any job is launched.
        bad_empty_argv = _expect_value_error(
            lambda: sup.start_job(
                "x", argv=[], cwd=str(td), check_security=False
            )
        )
        bad_arg_type = _expect_value_error(
            lambda: sup.start_job(
                "x", argv=[sys.executable, ""], cwd=str(td), check_security=False
            )
        )
        bad_stdin = _expect_value_error(
            lambda: sup.start_job(
                "x",
                argv=[sys.executable, "-c", "pass"],
                stdin_data="not-bytes",  # type: ignore[arg-type]
                cwd=str(td),
                check_security=False,
            )
        )
        check(
            "SUP: invalid argv and non-bytes stdin_data raise ValueError",
            bad_empty_argv and bad_arg_type and bad_stdin,
        )
    finally:
        sup.shutdown()


async def _check_supervisor_cleanup_files(td: Path) -> None:
    sup = ps.ProcessSupervisor(logs_dir=td / "jobs_cleanup", grace_seconds=0.5)
    try:
        tmp_file = td / "temp_password_cleanup.txt"
        tmp_file.write_text("secret-temp", encoding="utf-8")
        meta = sup.start_job(
            "echo noop",
            argv=[sys.executable, "-c", "print('cleanup-ok')"],
            cwd=str(td),
            label="cleanup_job",
            hard_timeout=15,
            check_security=False,
            cleanup_files=[tmp_file],
        )
        check(
            "SUP: cleanup_files is not exposed in returned job metadata",
            "cleanup_files" not in meta and "temp_password_cleanup" not in json.dumps(meta),
            str(meta),
        )
        snap = await sup.wait_job_async(meta["id"], timeout=10.0)
        check(
            "SUP: cleanup_files job succeeds",
            snap is not None and snap["status"] == "succeeded" and snap["exit_code"] == 0,
            repr(snap and snap.get("status")),
        )
        check(
            "SUP: cleanup_files temp file is unlinked after the job finishes",
            not tmp_file.exists(),
        )
        jobs_json = sup.logs_dir / "jobs.json"
        persisted = jobs_json.read_text(encoding="utf-8") if jobs_json.is_file() else ""
        check(
            "SUP: cleanup_files is not persisted in jobs.json",
            "cleanup_files" not in persisted and "temp_password_cleanup" not in persisted,
            persisted[:200],
        )
    finally:
        sup.shutdown()


# ---------------------------------------------------------------------------
# 2. config._validate: dev_tools clamping and password stripping
# ---------------------------------------------------------------------------


def _check_config_dev_tools() -> None:
    defaults = copy.deepcopy(cfg.DEFAULT_CONFIG)
    check(
        "CFG: DEFAULT_CONFIG has dev_tools defaults",
        defaults["dev_tools"]["codebuddy"]["default_model"] == "deepseek-v4.1-flash"
        and defaults["dev_tools"]["codebuddy"]["default_wait_seconds"] == 50
        and defaults["dev_tools"]["codebuddy"]["default_timeout"] == 300
        and defaults["dev_tools"]["dev_servers"]["servers"] == {},
    )

    c = copy.deepcopy(cfg.DEFAULT_CONFIG)
    c["dev_tools"] = {
        "codebuddy": {
            "executable": "  C:/tools/codebuddy.exe  ",
            "default_model": "   ",
            "default_cwd": "  /work  ",
            "default_wait_seconds": 999,
            "default_timeout": 1,
            "bypass_proxy": 1,
        },
        "dev_servers": {
            "default_server": "  prod  ",
            "servers": {
                "prod": {
                    "host": "  dev.example.com  ",
                    "user": "  deploy  ",
                    "port": 99999,
                    "default_cwd": "  ",
                    "connect_timeout": 1,
                    "identity_file": "  ~/.ssh/id_ed25519  ",
                    "extra_ssh_options": [" -o StrictHostKeyChecking=no ", "", 123],
                    "password": "secret-one",
                    "Password": "secret-two",
                    "note": "kept",
                },
                "low": {
                    "host": "low.example.com",
                    "port": 0,
                    "connect_timeout": 999,
                    "password": "secret-three",
                },
                "bad-entry": "not-a-dict",
                "  ": {"host": "ignored.example.com"},
            },
        },
    }
    v = cfg._validate(c)
    cb = v["dev_tools"]["codebuddy"]
    check(
        "CFG: codebuddy strings trimmed and model defaulted",
        cb["executable"] == "C:/tools/codebuddy.exe"
        and cb["default_model"] == "deepseek-v4.1-flash"
        and cb["default_cwd"] == "/work"
        and cb["bypass_proxy"] is True,
    )
    check(
        "CFG: codebuddy wait/timeout clamped to bounds",
        cb["default_wait_seconds"] == 110 and cb["default_timeout"] == 15,
        f"wait={cb['default_wait_seconds']} timeout={cb['default_timeout']}",
    )

    c2 = copy.deepcopy(cfg.DEFAULT_CONFIG)
    c2["dev_tools"] = {
        "codebuddy": {
            "default_wait_seconds": 0,
            "default_timeout": 99999,
            "bypass_proxy": False,
        },
        "dev_servers": {"servers": {}},
    }
    cb2 = cfg._validate(c2)["dev_tools"]["codebuddy"]
    check(
        "CFG: codebuddy low/high clamps",
        cb2["default_wait_seconds"] == 5 and cb2["default_timeout"] == 900,
    )

    c3 = copy.deepcopy(cfg.DEFAULT_CONFIG)
    c3["dev_tools"] = {"codebuddy": {"default_wait_seconds": True, "default_timeout": "bad"}}
    cb3 = cfg._validate(c3)["dev_tools"]["codebuddy"]
    check(
        "CFG: invalid codebuddy numbers fall back to defaults",
        cb3["default_wait_seconds"] == 50 and cb3["default_timeout"] == 300,
    )

    ds = v["dev_tools"]["dev_servers"]
    prod = ds["servers"]["prod"]
    low = ds["servers"]["low"]
    check(
        "CFG: dev_servers default_server and entries normalized",
        ds["default_server"] == "prod"
        and set(ds["servers"].keys()) == {"prod", "low"}
        and prod["host"] == "dev.example.com"
        and prod["user"] == "deploy"
        and prod["port"] == 65535
        and prod["default_cwd"] == "~"
        and prod["connect_timeout"] == 3
        and prod["identity_file"] == "~/.ssh/id_ed25519"
        and prod["extra_ssh_options"] == ["-o StrictHostKeyChecking=no", "123"]
        and prod.get("note") == "kept",
    )
    check(
        "CFG: dev server port/connect_timeout low and high clamps",
        low["port"] == 1 and low["connect_timeout"] == 60,
    )
    check(
        "CFG: plaintext passwords stripped from every server entry",
        "password" not in prod
        and "Password" not in prod
        and not any(k.lower() == "password" for k in prod.keys())
        and "password" not in low
        and "secret-one" not in json.dumps(v["dev_tools"]),
    )

    c4 = copy.deepcopy(cfg.DEFAULT_CONFIG)
    c4["dev_tools"] = "invalid"
    v4 = cfg._validate(c4)
    check(
        "CFG: non-dict dev_tools is normalized to defaults",
        isinstance(v4["dev_tools"], dict)
        and v4["dev_tools"]["codebuddy"]["default_model"] == "deepseek-v4.1-flash"
        and v4["dev_tools"]["dev_servers"]["servers"] == {},
    )


# ---------------------------------------------------------------------------
# 2b. SSH server allowlist parsing and resolution
# ---------------------------------------------------------------------------


def _check_parse_ssh_server_spec() -> None:
    parsed = cfg.parse_ssh_server_spec("name=user@host:2222:/srv/app")
    check(
        "SSHSPEC: parses name=user@host:port:cwd",
        parsed is not None
        and parsed["name"] == "name"
        and parsed["user"] == "user"
        and parsed["host"] == "host"
        and parsed["port"] == 2222
        and parsed["default_cwd"] == "/srv/app",
        str(parsed),
    )
    parsed_home = cfg.parse_ssh_server_spec("name=user@host:~/repo")
    check(
        "SSHSPEC: parses home-relative cwd with default port 22",
        parsed_home is not None
        and parsed_home["name"] == "name"
        and parsed_home["user"] == "user"
        and parsed_home["host"] == "host"
        and parsed_home["port"] == 22
        and parsed_home["default_cwd"] == "~/repo",
        str(parsed_home),
    )
    parsed_bare = cfg.parse_ssh_server_spec("user@host")
    check(
        "SSHSPEC: bare user@host defaults name to host, port 22, cwd ~",
        parsed_bare is not None
        and parsed_bare["name"] == "host"
        and parsed_bare["user"] == "user"
        and parsed_bare["host"] == "host"
        and parsed_bare["port"] == 22
        and parsed_bare["default_cwd"] == "~",
        str(parsed_bare),
    )
    parsed_ipv6 = cfg.parse_ssh_server_spec("[::1]:2200:/work")
    check(
        "SSHSPEC: parses bracketed IPv6 host with port and cwd",
        parsed_ipv6 is not None
        and parsed_ipv6["name"] == "::1"
        and parsed_ipv6["user"] == ""
        and parsed_ipv6["host"] == "::1"
        and parsed_ipv6["port"] == 2200
        and parsed_ipv6["default_cwd"] == "/work",
        str(parsed_ipv6),
    )
    check(
        "SSHSPEC: blank and comment lines return None",
        cfg.parse_ssh_server_spec("") is None
        and cfg.parse_ssh_server_spec("   ") is None
        and cfg.parse_ssh_server_spec("# comment") is None
        and cfg.parse_ssh_server_spec("  # comment") is None,
    )
    check(
        "SSHSPEC: rejects plaintext passwords",
        _expect_value_error(lambda: cfg.parse_ssh_server_spec("user:pass@host")),
    )
    check(
        "SSHSPEC: rejects SSH option injection",
        _expect_value_error(lambda: cfg.parse_ssh_server_spec("-oProxyCommand=evil"))
        and _expect_value_error(lambda: cfg.parse_ssh_server_spec("alice@-evilhost")),
    )
    check(
        "SSHSPEC: rejects out-of-range port",
        _expect_value_error(lambda: cfg.parse_ssh_server_spec("host:99999")),
    )


def _check_get_allowed_ssh_servers() -> None:
    # Clearing Allowed SSH Servers in Dashboard revokes all SSH access even when
    # legacy dev_tools.dev_servers.servers entries still exist.
    cleared_cfg = {
        "security": {"access_scope": {"allowed_ssh_servers": []}},
        "dev_tools": {
            "dev_servers": {
                "default_server": "prod",
                "servers": {
                    "prod": {
                        "host": "dev.example.com",
                        "user": "deploy",
                        "port": 2222,
                        "default_cwd": "/srv/app",
                        "identity_file": "~/.ssh/id_prod",
                        "connect_timeout": 12,
                    },
                },
            }
        },
    }
    default_cleared, servers_cleared = cfg.get_allowed_ssh_servers(cleared_cfg)
    check(
        "SSHALLOW: empty allowed_ssh_servers returns empty even with dev_servers entries",
        default_cleared == "" and servers_cleared == {},
        str((default_cleared, servers_cleared)),
    )

    populated_cfg = {
        "security": {
            "access_scope": {
                "allowed_ssh_servers": [
                    "prod=deploy@dev.example.com:2222:/srv/app",
                    "staging=ops@stage.example.com:2200",
                ],
            }
        },
        "dev_tools": {
            "dev_servers": {
                "default_server": "prod",
                "servers": {
                    "prod": {
                        "host": "override.example.com",
                        "user": "override",
                        "port": 9999,
                        "default_cwd": "/override",
                        "identity_file": "  ~/.ssh/id_prod  ",
                        "connect_timeout": 12,
                        "extra_ssh_options": [" -o StrictHostKeyChecking=no ", ""],
                    },
                    "staging": {
                        "connect_timeout": 999,
                    },
                },
            }
        },
    }
    default_name, servers = cfg.get_allowed_ssh_servers(populated_cfg)
    prod = servers.get("prod", {})
    staging = servers.get("staging", {})
    check(
        "SSHALLOW: authoritative allowlist entries parsed and transport overrides merged",
        default_name == "prod"
        and set(servers.keys()) == {"prod", "staging"}
        and prod.get("host") == "dev.example.com"
        and prod.get("user") == "deploy"
        and prod.get("port") == 2222
        and prod.get("default_cwd") == "/srv/app"
        and prod.get("identity_file") == "~/.ssh/id_prod"
        and prod.get("connect_timeout") == 12
        and prod.get("extra_ssh_options") == ["-o StrictHostKeyChecking=no"]
        and staging.get("host") == "stage.example.com"
        and staging.get("port") == 2200
        and staging.get("default_cwd") == "~"
        and staging.get("connect_timeout") == 60,
        str(servers),
    )


def _check_web_allowed_ssh_servers_ui() -> None:
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    app_js = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
    check(
        "WEB: Dashboard exposes structured Allowed SSH Servers controls and field",
        'id="scopeSshServersList"' in html
        and 'id="addSshServerBtn"' in html
        and "allowed_ssh_servers" in html
        and 'id="scopeSshServers"' not in html,
    )
    check(
        "WEB: app.js renders and collects SSH server rows via structured controls",
        "scopeSshServersList" in app_js
        and "addSshServerBtn" in app_js
        and "renderSshServerRows" in app_js
        and "collectSshServerRows" in app_js
        and "allowed_ssh_servers" in app_js,
    )


# ---------------------------------------------------------------------------
# 2c. Structured Allowed SSH Server entries and normalization
# ---------------------------------------------------------------------------


def _check_normalize_ssh_server_entry() -> None:
    normalized = cfg.normalize_ssh_server_entry(
        {
            "name": "  prod  ",
            "host": "  dev.example.com  ",
            "user": "  deploy  ",
            "port": "2222",
            "default_cwd": "  /srv/app  ",
            "password": "secret-value",
            "clear_password": True,
            "has_password": True,
        }
    )
    check(
        "SSHNORM: dict entry normalized to canonical fields",
        normalized
        == {
            "name": "prod",
            "host": "dev.example.com",
            "port": 2222,
            "user": "deploy",
            "default_cwd": "/srv/app",
        },
        str(normalized),
    )
    check(
        "SSHNORM: secret and derived flags are stripped from entry",
        normalized is not None
        and not any(
            key in normalized for key in ("password", "clear_password", "has_password")
        ),
    )
    defaults = cfg.normalize_ssh_server_entry({"host": "host.example.com"})
    check(
        "SSHNORM: missing name/port/cwd fall back to host/22/~",
        defaults == {
            "name": "host.example.com",
            "host": "host.example.com",
            "port": 22,
            "user": "",
            "default_cwd": "~",
        },
        str(defaults),
    )
    check(
        "SSHNORM: rejects empty, leading-dash, and malformed hosts",
        _expect_value_error(lambda: cfg.normalize_ssh_server_entry({"host": ""}))
        and _expect_value_error(lambda: cfg.normalize_ssh_server_entry({"host": "   "}))
        and _expect_value_error(lambda: cfg.normalize_ssh_server_entry({"host": "-evil"}))
        and _expect_value_error(lambda: cfg.normalize_ssh_server_entry({"host": "bad host"}))
        and _expect_value_error(lambda: cfg.normalize_ssh_server_entry({"name": "x"})),
    )
    check(
        "SSHNORM: rejects leading-dash or colon-containing users",
        _expect_value_error(
            lambda: cfg.normalize_ssh_server_entry({"host": "h", "user": "-oProxyCommand"})
        )
        and _expect_value_error(
            lambda: cfg.normalize_ssh_server_entry({"host": "h", "user": "a:b"})
        ),
    )
    check(
        "SSHNORM: rejects invalid ports",
        _expect_value_error(lambda: cfg.normalize_ssh_server_entry({"host": "h", "port": 0}))
        and _expect_value_error(
            lambda: cfg.normalize_ssh_server_entry({"host": "h", "port": 70000})
        )
        and _expect_value_error(
            lambda: cfg.normalize_ssh_server_entry({"host": "h", "port": "abc"})
        )
        and _expect_value_error(
            lambda: cfg.normalize_ssh_server_entry({"host": "h", "port": True})
        ),
    )

    dup_cfg = copy.deepcopy(cfg.DEFAULT_CONFIG)
    dup_cfg["security"]["access_scope"]["allowed_ssh_servers"] = [
        {"name": "dup", "host": "one.example.com"},
        {"name": "dup", "host": "two.example.com"},
    ]
    check(
        "SSHNORM: _validate rejects duplicate SSH server names",
        _expect_value_error(lambda: cfg._validate(dup_cfg)),
    )


def _check_ssh_secrets_store(td: Path) -> None:
    secrets_path = td / "ssh-secrets.json"
    with mock.patch.object(cfg, "SSH_SECRETS_PATH", secrets_path):
        check(
            "SECRETS: missing store loads empty and yields empty password",
            cfg.load_ssh_secrets() == {} and cfg.get_ssh_password("prod") == "",
        )

        cfg.save_ssh_secrets({"prod": "pw-one", "staging": "pw-two", "empty": ""})
        check(
            "SECRETS: save persists non-empty passwords and load reads them",
            secrets_path.is_file()
            and cfg.load_ssh_secrets() == {"prod": "pw-one", "staging": "pw-two"}
            and cfg.get_ssh_password("prod") == "pw-one"
            and cfg.get_ssh_password("  staging  ") == "pw-two"
            and cfg.get_ssh_password("missing") == "",
        )

        cfg.update_ssh_secrets_from_entries(
            [
                {"name": "prod", "password": "pw-new"},
                {"name": "staging", "password": "pw-three"},
                {"name": "extra", "password": "pw-extra"},
            ],
            {"prod", "staging", "extra"},
        )
        check(
            "SECRETS: update sets new passwords for entries",
            cfg.load_ssh_secrets()
            == {"prod": "pw-new", "staging": "pw-three", "extra": "pw-extra"},
            str(cfg.load_ssh_secrets()),
        )

        cfg.update_ssh_secrets_from_entries(
            [{"name": "prod", "password": ""}],
            {"prod", "staging", "extra"},
        )
        check(
            "SECRETS: blank password keeps the existing saved password",
            cfg.get_ssh_password("prod") == "pw-new",
        )

        cfg.update_ssh_secrets_from_entries(
            [{"name": "staging", "clear_password": True}],
            {"prod", "staging", "extra"},
        )
        check(
            "SECRETS: clear_password removes the saved password",
            "staging" not in cfg.load_ssh_secrets()
            and set(cfg.load_ssh_secrets().keys()) == {"prod", "extra"},
        )

        cfg.update_ssh_secrets_from_entries([], {"extra"})
        check(
            "SECRETS: deleted servers are pruned from the store",
            cfg.load_ssh_secrets() == {"extra": "pw-extra"},
            str(cfg.load_ssh_secrets()),
        )

        cfg.update_ssh_secrets_from_entries(
            [{"name": "extra", "clear_password": True}], {"extra"}
        )
        check(
            "SECRETS: empty store auto-removes the secrets file",
            cfg.load_ssh_secrets() == {} and not secrets_path.exists(),
        )

        # Security integration checks run against the temporary store only.
        check(
            "SECRETS: ssh-secrets.json is hard-protected and canonical-protected",
            "ssh-secrets.json" in security.HARD_PROTECTED_FILENAMES
            and "ssh-secrets.json" in security._CANONICAL_PROTECTED_RELATIVE,
        )
        ok_cmd, reason = security.check_command("cat ssh-secrets.json")
        check(
            "SECRETS: check_command blocks commands referencing ssh-secrets.json",
            ok_cmd is False and "ssh-secrets.json" in reason,
            reason,
        )

        saved_password = "SuperSecretPass99"
        cfg.save_ssh_secrets({"prod": saved_password})
        check(
            "SECRETS: saved password is read back from the temporary store",
            cfg.get_ssh_password("prod") == saved_password,
        )
        # The redaction path recognizes stored credential values under any server name.
        sanitized = security.sanitize_output(f"leak {saved_password} here")
        check(
            "SECRETS: sanitize_output redacts saved SSH passwords",
            sanitized == "leak [REDACTED] here"
            and saved_password not in sanitized,
            sanitized,
        )


def _check_dev_server_password_argv() -> None:
    srv = {
        "host": "dev.example.com",
        "user": "deploy",
        "port": 2222,
        "connect_timeout": 12,
        "identity_file": "~/.ssh/id_prod",
        "extra_ssh_options": ["-o", "StrictHostKeyChecking=accept-new"],
    }
    password = "SuperSecretPass99"

    def _which_windows(name: str) -> str | None:
        if name == "plink":
            return "C:/putty/plink.exe"
        if name == "pscp":
            return "C:/putty/pscp.exe"
        return None

    with mock.patch.object(dev_server.pos, "IS_WINDOWS", True), mock.patch(
        "shutil.which", side_effect=_which_windows
    ):
        argv, pw_file = dev_server._build_ssh_exec_argv(
            srv, "prod", ["bash", "-s"], password=password
        )
        check(
            "DS: Windows plink exec uses -pwfile and never exposes password in argv",
            pw_file is not None
            and argv[0] == "C:/putty/plink.exe"
            and "-pwfile" in argv
            and argv[argv.index("-pwfile") + 1] == str(pw_file)
            and "-P" in argv
            and argv[argv.index("-P") + 1] == "2222"
            and "deploy@dev.example.com" in argv
            and argv[-2:] == ["bash", "-s"]
            and all(password not in arg for arg in argv),
            str(argv),
        )
        check(
            "DS: plink temp password file contains password and cleans up",
            pw_file is not None
            and Path(pw_file).read_bytes() == (password + "\n").encode("utf-8"),
        )
        dev_server._unlink_silent(pw_file)
        check(
            "DS: plink temp password file is removed by cleanup helper",
            pw_file is not None and not Path(pw_file).exists(),
        )

        scp_argv, scp_pw_file = dev_server._build_scp_argv(
            srv,
            "prod",
            "pull",
            "deploy@dev.example.com:/remote/file.txt",
            "C:/local/file.txt",
            True,
            password=password,
        )
        check(
            "DS: Windows pscp uses -pwfile and never exposes password in argv",
            scp_pw_file is not None
            and scp_argv[0] == "C:/putty/pscp.exe"
            and "-pwfile" in scp_argv
            and scp_argv[scp_argv.index("-pwfile") + 1] == str(scp_pw_file)
            and "-r" in scp_argv
            and all(password not in arg for arg in scp_argv),
            str(scp_argv),
        )
        dev_server._unlink_silent(scp_pw_file)
        check(
            "DS: pscp temp password file is removed by cleanup helper",
            scp_pw_file is not None and not Path(scp_pw_file).exists(),
        )

    def _which_linux(name: str) -> str | None:
        if name in ("sshpass", "ssh", "scp"):
            return f"/usr/bin/{name}"
        return None

    with mock.patch.object(dev_server.pos, "IS_WINDOWS", False), mock.patch(
        "shutil.which", side_effect=_which_linux
    ):
        argv, pw_file = dev_server._build_ssh_exec_argv(
            srv, "prod", ["bash", "-s"], password=password
        )
        check(
            "DS: Linux sshpass exec uses -f pwfile and never exposes password in argv",
            pw_file is not None
            and argv[0] == "/usr/bin/sshpass"
            and argv[1] == "-f"
            and argv[2] == str(pw_file)
            and argv[3] == "/usr/bin/ssh"
            and "BatchMode=no" in argv
            and all(password not in arg for arg in argv)
            and Path(pw_file).read_bytes() == (password + "\n").encode("utf-8"),
            str(argv),
        )
        dev_server._unlink_silent(pw_file)
        check(
            "DS: sshpass temp password file is removed by cleanup helper",
            pw_file is not None and not Path(pw_file).exists(),
        )

        scp_argv, scp_pw_file = dev_server._build_scp_argv(
            srv,
            "prod",
            "push",
            "deploy@dev.example.com:/remote/file.txt",
            "/local/file.txt",
            False,
            password=password,
        )
        check(
            "DS: Linux sshpass scp uses -f pwfile and never exposes password in argv",
            scp_pw_file is not None
            and scp_argv[0] == "/usr/bin/sshpass"
            and scp_argv[1] == "-f"
            and scp_argv[2] == str(scp_pw_file)
            and scp_argv[3] == "/usr/bin/scp"
            and all(password not in arg for arg in scp_argv),
            str(scp_argv),
        )
        dev_server._unlink_silent(scp_pw_file)
        check(
            "DS: sshpass scp temp password file is removed by cleanup helper",
            scp_pw_file is not None and not Path(scp_pw_file).exists(),
        )


# ---------------------------------------------------------------------------
# 3. ToolRegistry count and effective_policy for the 8 new tools
# ---------------------------------------------------------------------------

_NEW_TOOLS = (
    "codebuddy_run",
    "remote_exec",
    "remote_list_dir",
    "remote_read_file",
    "remote_write_file",
    "remote_edit_file",
    "remote_search_code",
    "remote_transfer",
)
_NEW_READ_ONLY = {"remote_list_dir", "remote_read_file", "remote_search_code"}
_NEW_MUTATING = set(_NEW_TOOLS) - _NEW_READ_ONLY


def _check_registry_and_policy() -> None:
    all_tools = tr.ToolRegistry.list_all()
    names = [t.name for t in all_tools]
    check(
        "REG: ToolRegistry exposes exactly 70 built-in tools",
        len(names) == 70 and len(set(names)) == 70,
        f"count={len(names)}",
    )
    check(
        "REG: all 8 dev tools are registered",
        all(tr.ToolRegistry.is_registered(n) for n in _NEW_TOOLS),
    )
    check(
        "REG: risk tiers match read-only vs mutating tools",
        all(tr.ToolRegistry.get_risk_tier(n) == tr.RiskTier.READ_ONLY for n in _NEW_READ_ONLY)
        and all(tr.ToolRegistry.get_risk_tier(n) == tr.RiskTier.MUTATING for n in _NEW_MUTATING),
    )

    def _policy_cfg(default_policy: str, require_approval: bool, overrides: dict | None = None) -> dict:
        c = copy.deepcopy(cfg.DEFAULT_CONFIG)
        c["security"]["default_policy"] = default_policy
        c["security"]["require_approval"] = require_approval
        c["security"]["tool_policy"] = dict(overrides or {})
        return c

    c_allow = _policy_cfg("allow", True)
    check(
        "POL: default allow + require_approval keeps read-only tools allow",
        all(security.effective_policy(n, c_allow) == "allow" for n in _NEW_READ_ONLY),
    )
    check(
        "POL: default allow + require_approval escalates mutating tools to ask",
        all(security.effective_policy(n, c_allow) == "ask" for n in _NEW_MUTATING),
    )

    c_no_appr = _policy_cfg("allow", False)
    check(
        "POL: default allow without require_approval allows all 8 new tools",
        all(security.effective_policy(n, c_no_appr) == "allow" for n in _NEW_TOOLS),
    )

    c_deny = _policy_cfg("deny", True)
    check(
        "POL: default deny denies all 8 new tools",
        all(security.effective_policy(n, c_deny) == "deny" for n in _NEW_TOOLS),
    )

    c_override = _policy_cfg(
        "deny", True, {"remote_exec": "allow", "codebuddy_run": "deny"}
    )
    check(
        "POL: per-tool overrides take precedence over default policy",
        security.effective_policy("remote_exec", c_override) == "allow"
        and security.effective_policy("codebuddy_run", c_override) == "deny"
        and security.effective_policy("remote_read_file", c_override) == "deny",
    )
    check(
        "POL: unknown tools remain fail-closed deny",
        security.effective_policy("nonexistent_dev_tool_xyz", c_no_appr) == "deny",
    )


# ---------------------------------------------------------------------------
# 4. codebuddy_tools and dev_server helper functions
# ---------------------------------------------------------------------------


def _check_codebuddy_helpers(td: Path) -> None:
    check(
        "CB: _clamp bounds values",
        codebuddy_tools._clamp(0, 5, 110) == 5
        and codebuddy_tools._clamp(999, 5, 110) == 110
        and codebuddy_tools._clamp(50, 5, 110) == 50,
    )

    fake_exe = td / "fake-codebuddy"
    fake_exe.write_text("#!/bin/sh\n", encoding="utf-8")
    argv = codebuddy_tools._resolve_codebuddy_command(
        str(fake_exe), "test-model", continue_session=False
    )
    argv_cont = codebuddy_tools._resolve_codebuddy_command(
        str(fake_exe), "test-model", continue_session=True
    )
    check(
        "CB: _resolve_codebuddy_command builds direct argv with model args",
        Path(argv[0]).resolve() == fake_exe.resolve()
        and argv[1:] == ["-p", "-y", "--model", "test-model"]
        and argv_cont[1:] == ["-c", "-p", "-y", "--model", "test-model"],
    )
    try:
        codebuddy_tools._resolve_codebuddy_command(
            str(td / "missing-codebuddy"), "m", False
        )
        missing_raised = False
    except FileNotFoundError:
        missing_raised = True
    check("CB: missing executable override raises FileNotFoundError", missing_raised)

    with mock.patch.dict(
        os.environ,
        {
            "HTTP_PROXY": "http://proxy.local:8080",
            "HTTPS_PROXY": "http://proxy.local:8443",
            "NO_PROXY": "localhost,127.0.0.1",
            "http_proxy": "http://proxy.local:8080",
        },
        clear=False,
    ):
        env_keep = codebuddy_tools._build_codebuddy_env(bypass_proxy=False)
        env_bypass = codebuddy_tools._build_codebuddy_env(bypass_proxy=True)
    check(
        "CB: _build_codebuddy_env forwards proxies unless bypassed",
        env_keep.get("HTTP_PROXY") == "http://proxy.local:8080"
        and env_keep.get("NO_PROXY") == "localhost,127.0.0.1"
        and "HTTP_PROXY" not in env_bypass
        and "http_proxy" not in env_bypass
        and env_bypass.get("NO_PROXY") == "localhost,127.0.0.1"
        and env_keep.get("NODE_NO_WARNINGS") == "1"
        and env_keep.get("PYTHONIOENCODING") == "utf-8",
    )

    cleaned = codebuddy_tools._clean_stderr(
        "ExperimentalWarning UNDICI-EHPA something\n"
        "fatal: upstream failed\n"
        "run with --trace-warnings for details\n"
    )
    check("CB: _clean_stderr strips Node warning noise", cleaned == "fatal: upstream failed")
    check(
        "CB: _has_gateway_502 detects upstream gateway failures",
        codebuddy_tools._has_gateway_502("502 Bad Gateway\n", "")
        and codebuddy_tools._has_gateway_502("", "line\n502 proxy error\n")
        and not codebuddy_tools._has_gateway_502("ok\n", "500 internal error\n"),
    )


def _check_dev_server_helpers(td: Path) -> None:
    cfg_data = {
        "security": {
            "access_scope": {
                "allowed_ssh_servers": [
                    "prod=deploy@dev.example.com:2222:/srv/app",
                ],
            }
        },
        "dev_tools": {
            "dev_servers": {
                "default_server": "prod",
                "servers": {
                    "prod": {
                        "connect_timeout": 12,
                        "identity_file": "~/.ssh/id_prod",
                        "extra_ssh_options": ["-o", "StrictHostKeyChecking=accept-new"],
                    },
                },
            }
        },
    }
    name, entry = dev_server._resolve_server("", cfg_data)
    name_explicit, _ = dev_server._resolve_server("  prod  ", cfg_data)
    check(
        "DS: _resolve_server resolves default and explicit servers from allowed_ssh_servers",
        name == "prod"
        and entry["host"] == "dev.example.com"
        and entry["user"] == "deploy"
        and entry["port"] == 2222
        and entry["default_cwd"] == "/srv/app"
        and entry["connect_timeout"] == 12
        and entry["identity_file"] == "~/.ssh/id_prod"
        and name_explicit == "prod",
    )
    invalid_cfg_data = {
        "security": {
            "access_scope": {
                "allowed_ssh_servers": [
                    "nohost=",
                    "-evilhost",
                    "  ",
                    "# comment",
                    "stillbad=@host",
                ],
            }
        }
    }
    check(
        "DS: _resolve_server rejects missing/unknown/invalid allowed server entries",
        _expect_value_error(lambda: dev_server._resolve_server("", {"dev_tools": {}}))
        and _expect_value_error(lambda: dev_server._resolve_server("nope", cfg_data))
        and _expect_value_error(lambda: dev_server._resolve_server("", invalid_cfg_data))
        and _expect_value_error(lambda: dev_server._resolve_server("bad", invalid_cfg_data)),
    )

    with mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": "/tmp/ssh-agent.sock"}, clear=False):
        ssh_env = dev_server._build_ssh_env()
    check("DS: _build_ssh_env forwards SSH_AUTH_SOCK", ssh_env.get("SSH_AUTH_SOCK") == "/tmp/ssh-agent.sock")

    with mock.patch("shutil.which", return_value="/usr/bin/ssh"):
        argv = dev_server._build_ssh_base_argv(entry)
    check(
        "DS: _build_ssh_base_argv builds hardened SSH options",
        argv[0] == "/usr/bin/ssh"
        and "-o" in argv
        and "BatchMode=yes" in argv
        and "ConnectTimeout=12" in argv
        and "-p" in argv
        and argv[argv.index("-p") + 1] == "2222"
        and "-i" in argv
        and argv[argv.index("-i") + 1] == "~/.ssh/id_prod"
        and "StrictHostKeyChecking=accept-new" in argv
        and argv[-1] == "deploy@dev.example.com",
        str(argv),
    )
    with mock.patch("shutil.which", return_value=None):
        try:
            dev_server._build_ssh_base_argv(entry)
            no_ssh_raised = False
        except RuntimeError:
            no_ssh_raised = True
    check("DS: _build_ssh_base_argv raises when ssh is unavailable", no_ssh_raised)

    cleaned = dev_server._clean_ssh_stderr(
        "close - IO is still pending on closed socket.\r\n"
        "real ssh error\n"
    )
    check(
        "DS: _clean_ssh_stderr strips Windows OpenSSH shutdown noise",
        cleaned == "real ssh error",
    )

    fake_ok = SimpleNamespace(returncode=0, stdout=b'{"ok": true}', stderr=b"")
    with mock.patch.object(dev_server, "_build_ssh_base_argv", return_value=["ssh"]), \
         mock.patch("subprocess.run", return_value=fake_ok) as run_mock:
        result = dev_server._run_remote_python(entry, "print(1)", {"path": "/x"})
    sent_input = run_mock.call_args.kwargs.get("input")
    sent_argv = run_mock.call_args.args[0]
    check(
        "DS: _run_remote_python sends JSON payload and parses JSON result",
        result == {"ok": True}
        and json.loads(sent_input.decode("utf-8"))
        == {"code": "print(1)", "payload": {"path": "/x"}}
        and sent_argv[-3:] == ["python3", "-c", dev_server._SSH_PY_BOOTSTRAP]
        and "\n" not in dev_server._SSH_PY_BOOTSTRAP,
    )
    fake_fail = SimpleNamespace(returncode=2, stdout=b"", stderr=b"boom")
    with mock.patch.object(dev_server, "_build_ssh_base_argv", return_value=["ssh"]), \
         mock.patch("subprocess.run", return_value=fake_fail):
        try:
            dev_server._run_remote_python(entry, "code", {})
            failed_raised = False
        except RuntimeError as exc:
            failed_raised = "boom" in str(exc)
    check("DS: _run_remote_python raises RuntimeError on non-zero exit", failed_raised)


# ---------------------------------------------------------------------------
# 5. Execute _REMOTE_*_CODE scripts locally against a temp directory
# ---------------------------------------------------------------------------


def _run_remote_script(code: str, payload: dict) -> dict:
    proc = subprocess.run(
        [sys.executable, "-c", code],
        input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        capture_output=True,
        timeout=30,
    )
    if proc.returncode != 0:
        return {
            "_returncode": proc.returncode,
            "_stderr": proc.stderr.decode("utf-8", errors="replace"),
        }
    text = proc.stdout.decode("utf-8", errors="replace").strip()
    try:
        return json.loads(text)
    except ValueError:
        return {"_invalid_json": text}


def _check_remote_scripts(td: Path) -> None:
    remote_root = td / "remote"
    remote_root.mkdir()
    (remote_root / "sub").mkdir()
    (remote_root / "a.txt").write_text("aaaaa", encoding="utf-8")
    (remote_root / "b.txt").write_text("bb", encoding="utf-8")
    (remote_root / ".hidden").write_text("hidden", encoding="utf-8")

    # --- remote_list_dir ---
    res = _run_remote_script(
        dev_server._REMOTE_LIST_DIR_CODE,
        {"path": str(remote_root), "default_cwd": str(td), "max_entries": 200, "show_hidden": False},
    )
    names = [e["name"] for e in res.get("entries", [])]
    check(
        "RS: _REMOTE_LIST_DIR_CODE lists dirs first and hides dotfiles",
        res.get("ok") is True and res.get("total") == 3 and names == ["sub", "a.txt", "b.txt"],
        str(res),
    )
    res_hidden = _run_remote_script(
        dev_server._REMOTE_LIST_DIR_CODE,
        {"path": str(remote_root), "default_cwd": str(td), "max_entries": 1, "show_hidden": True},
    )
    check(
        "RS: _REMOTE_LIST_DIR_CODE honors show_hidden and max_entries",
        res_hidden.get("ok") is True
        and res_hidden.get("total") == 4
        and len(res_hidden.get("entries", [])) == 1
        and res_hidden["entries"][0]["name"] in ("sub", ".hidden"),
        str(res_hidden),
    )
    res_rel = _run_remote_script(
        dev_server._REMOTE_LIST_DIR_CODE,
        {"path": "sub", "default_cwd": str(remote_root), "max_entries": 10, "show_hidden": False},
    )
    res_missing = _run_remote_script(
        dev_server._REMOTE_LIST_DIR_CODE,
        {"path": str(remote_root / "missing"), "default_cwd": str(td)},
    )
    check(
        "RS: _REMOTE_LIST_DIR_CODE resolves relative paths and reports missing paths",
        res_rel.get("ok") is True
        and Path(res_rel.get("path", "")).resolve() == (remote_root / "sub").resolve()
        and res_missing.get("ok") is False
        and "Path not found" in str(res_missing.get("error", "")),
    )

    # --- remote_read_file ---
    read_file = remote_root / "lines.txt"
    read_file.write_text("line1\nline2\nline3\n", encoding="utf-8")
    res = _run_remote_script(
        dev_server._REMOTE_READ_FILE_CODE,
        {"path": str(read_file), "start_line": 2, "end_line": 3, "max_lines": 10},
    )
    check(
        "RS: _REMOTE_READ_FILE_CODE slices line ranges",
        res.get("ok") is True
        and res.get("total_lines") == 3
        and res.get("start") == 2
        and res.get("end") == 3
        and res.get("lines") == ["line2", "line3"]
        and res.get("bytes") == len(read_file.read_bytes()),
        str(res),
    )
    bin_file = remote_root / "binary.bin"
    bin_file.write_bytes(b"abc\x00def")
    res_missing = _run_remote_script(
        dev_server._REMOTE_READ_FILE_CODE, {"path": str(remote_root / "nope.txt")}
    )
    res_binary = _run_remote_script(
        dev_server._REMOTE_READ_FILE_CODE, {"path": str(bin_file)}
    )
    res_dir = _run_remote_script(
        dev_server._REMOTE_READ_FILE_CODE, {"path": str(remote_root)}
    )
    check(
        "RS: _REMOTE_READ_FILE_CODE rejects missing, binary, and directory targets",
        res_missing.get("ok") is False
        and "File not found" in str(res_missing.get("error", ""))
        and res_binary.get("ok") is False
        and "binary" in str(res_binary.get("error", "")).lower()
        and res_dir.get("ok") is False
        and "Not a regular file" in str(res_dir.get("error", "")),
    )

    # --- remote_write_file ---
    nested = remote_root / "nested" / "deep" / "out.txt"
    res = _run_remote_script(
        dev_server._REMOTE_WRITE_FILE_CODE,
        {
            "path": str(nested),
            "content": "hello-write",
            "create_dirs": True,
            "overwrite": True,
            "max_bytes": 1024,
        },
    )
    check(
        "RS: _REMOTE_WRITE_FILE_CODE writes atomically and creates parent dirs",
        res.get("ok") is True
        and res.get("overwritten") is False
        and res.get("bytes") == len(b"hello-write")
        and nested.read_text(encoding="utf-8") == "hello-write",
        str(res),
    )
    res_no_overwrite = _run_remote_script(
        dev_server._REMOTE_WRITE_FILE_CODE,
        {"path": str(nested), "content": "update", "overwrite": False, "create_dirs": True},
    )
    res_overwrite = _run_remote_script(
        dev_server._REMOTE_WRITE_FILE_CODE,
        {"path": str(nested), "content": "updated", "overwrite": True, "create_dirs": True},
    )
    res_too_big = _run_remote_script(
        dev_server._REMOTE_WRITE_FILE_CODE,
        {"path": str(remote_root / "big.txt"), "content": "12345", "max_bytes": 2},
    )
    res_no_dirs = _run_remote_script(
        dev_server._REMOTE_WRITE_FILE_CODE,
        {"path": str(remote_root / "no" / "dir" / "x.txt"), "content": "x", "create_dirs": False},
    )
    check(
        "RS: _REMOTE_WRITE_FILE_CODE enforces overwrite, max_bytes, and create_dirs",
        res_no_overwrite.get("ok") is False
        and "already exists" in str(res_no_overwrite.get("error", ""))
        and res_overwrite.get("ok") is True
        and res_overwrite.get("overwritten") is True
        and nested.read_text(encoding="utf-8") == "updated"
        and res_too_big.get("ok") is False
        and "exceeds max_write_bytes" in str(res_too_big.get("error", ""))
        and res_no_dirs.get("ok") is False
        and "Parent directory does not exist" in str(res_no_dirs.get("error", "")),
    )

    # --- remote_edit_file ---
    edit_file = remote_root / "edit.txt"
    edit_file.write_text("alpha beta alpha\n", encoding="utf-8")
    res_ambiguous = _run_remote_script(
        dev_server._REMOTE_EDIT_FILE_CODE,
        {"path": str(edit_file), "old_text": "alpha", "new_text": "gamma", "replace_all": False},
    )
    res_all = _run_remote_script(
        dev_server._REMOTE_EDIT_FILE_CODE,
        {"path": str(edit_file), "old_text": "alpha", "new_text": "gamma", "replace_all": True},
    )
    res_single = _run_remote_script(
        dev_server._REMOTE_EDIT_FILE_CODE,
        {"path": str(edit_file), "old_text": "beta", "new_text": "delta", "replace_all": False},
    )
    res_not_found = _run_remote_script(
        dev_server._REMOTE_EDIT_FILE_CODE,
        {"path": str(edit_file), "old_text": "missing", "new_text": "x"},
    )
    res_empty_old = _run_remote_script(
        dev_server._REMOTE_EDIT_FILE_CODE,
        {"path": str(edit_file), "old_text": "", "new_text": "x"},
    )
    check(
        "RS: _REMOTE_EDIT_FILE_CODE handles ambiguity, replace_all, and diffs",
        res_ambiguous.get("ok") is False
        and "matched 2 times" in str(res_ambiguous.get("error", ""))
        and res_all.get("ok") is True
        and res_all.get("replacements") == 2
        and "-alpha beta alpha" in str(res_all.get("diff", ""))
        and "+gamma beta gamma" in str(res_all.get("diff", ""))
        and res_single.get("ok") is True
        and res_single.get("replacements") == 1
        and edit_file.read_text(encoding="utf-8") == "gamma delta gamma\n"
        and res_not_found.get("ok") is False
        and "old_text not found" in str(res_not_found.get("error", ""))
        and res_empty_old.get("ok") is False
        and "must not be empty" in str(res_empty_old.get("error", "")),
        str(res_all),
    )

    # --- remote_search_code ---
    search_dir = remote_root / "search"
    search_dir.mkdir()
    (search_dir / "x.py").write_text("def foo():\n    return needle\n", encoding="utf-8")
    (search_dir / "y.txt").write_text("nothing here\n", encoding="utf-8")
    (search_dir / "out").mkdir()
    (search_dir / "out" / "skip.txt").write_text("needle in out\n", encoding="utf-8")

    res_fname = _run_remote_script(
        dev_server._REMOTE_SEARCH_CODE,
        {
            "path": str(search_dir),
            "query": r"^x\.py$",
            "filename_only": True,
            "max_results": 10,
            "timeout": 10,
        },
    )
    fname_results = res_fname.get("results") or []
    check(
        "RS: _REMOTE_SEARCH_CODE filename search finds matching basename",
        res_fname.get("ok") is True
        and len(fname_results) == 1
        and os.path.basename(fname_results[0]) == "x.py",
        str(res_fname),
    )

    if shutil.which("rg") or shutil.which("grep"):
        res_content = _run_remote_script(
            dev_server._REMOTE_SEARCH_CODE,
            {
                "path": str(search_dir),
                "query": "needle",
                "literal": True,
                "case_sensitive": True,
                "max_results": 10,
                "timeout": 10,
            },
        )
        content_results = res_content.get("results") or []
        check(
            "RS: _REMOTE_SEARCH_CODE content search finds matches and skips out/",
            res_content.get("ok") is True
            and any("needle" in line for line in content_results)
            and not any("skip.txt" in line for line in content_results),
            str(res_content),
        )
    else:
        print("[SKIP] RS: content search (no rg/grep on PATH)", flush=True)

    res_bad_re = _run_remote_script(
        dev_server._REMOTE_SEARCH_CODE,
        {"path": str(search_dir), "query": "[", "literal": False},
    )
    res_empty_q = _run_remote_script(
        dev_server._REMOTE_SEARCH_CODE, {"path": str(search_dir), "query": ""}
    )
    check(
        "RS: _REMOTE_SEARCH_CODE validates regex and non-empty query",
        res_bad_re.get("ok") is False
        and "Invalid regular expression" in str(res_bad_re.get("error", ""))
        and res_empty_q.get("ok") is False
        and "must not be empty" in str(res_empty_q.get("error", "")),
    )


_REMOTE_TOOLS = (
    "remote_exec",
    "remote_list_dir",
    "remote_read_file",
    "remote_write_file",
    "remote_edit_file",
    "remote_search_code",
    "remote_transfer",
)


# ---------------------------------------------------------------------------
# 6. Capability detection and built-in tool filtering for dev tools
# ---------------------------------------------------------------------------


def _check_capabilities_dev_tools() -> None:
    empty_cfg = {
        "security": {"access_scope": {"allowed_ssh_servers": []}},
        "dev_tools": {
            "codebuddy": {},
            "dev_servers": {"default_server": "", "servers": {}},
        },
    }
    # No configured servers: dev_server is False and all remote_* tools are hidden.
    caps_no_ds = capabilities.detect_platform_capabilities(
        is_windows=True,
        display_env={"session_type": "windows"},
        which_fn=lambda name: None,
        has_module_fn=lambda name: False,
        config_data=empty_cfg,
        has_codebuddy=False,
    )
    names_no_ds = capabilities.filter_available_builtin_names(caps_no_ds)
    check(
        "CAP: empty dev server config hides dev_server and all 7 remote_* tools",
        caps_no_ds["dev_server"] is False
        and all(t not in names_no_ds for t in _REMOTE_TOOLS),
        f"dev_server={caps_no_ds['dev_server']}",
    )
    check(
        "CAP: has_codebuddy=False hides codebuddy_run",
        caps_no_ds["codebuddy"] is False and "codebuddy_run" not in names_no_ds,
    )

    # Server in allowed_ssh_servers plus ssh on PATH enables dev_server and remote_* tools.
    server_cfg = {
        "security": {
            "access_scope": {
                "allowed_ssh_servers": ["prod=deploy@dev.example.com"],
            }
        },
        "dev_tools": {
            "codebuddy": {},
            "dev_servers": {"default_server": "prod", "servers": {}},
        },
    }
    caps_ds = capabilities.detect_platform_capabilities(
        is_windows=True,
        display_env={"session_type": "windows"},
        which_fn=lambda name: "/usr/bin/ssh" if name == "ssh" else None,
        has_module_fn=lambda name: False,
        config_data=server_cfg,
        has_codebuddy=False,
    )
    names_ds = capabilities.filter_available_builtin_names(caps_ds)
    check(
        "CAP: configured server + ssh exposes dev_server and all 7 remote_* tools",
        caps_ds["dev_server"] is True
        and all(t in names_ds for t in _REMOTE_TOOLS),
        f"dev_server={caps_ds['dev_server']}",
    )


# ---------------------------------------------------------------------------
# 7. context_tools._detect_runtime_environment dev_tools summary
# ---------------------------------------------------------------------------


def _check_runtime_environment_dev_tools() -> None:
    cfg_data = copy.deepcopy(cfg.DEFAULT_CONFIG)
    cfg_data["security"]["access_scope"]["allowed_ssh_servers"] = [
        "prod=deploy@dev.example.com:/srv/app",
        "staging=deploy@stage.example.com",
    ]
    cfg_data["dev_tools"]["dev_servers"] = {
        "default_server": "prod",
        "servers": {
            "prod": {
                "identity_file": "~/.ssh/id_prod",
                "connect_timeout": 15,
            },
            "staging": {
                "identity_file": "~/.ssh/id_stage",
            },
        },
    }
    with mock.patch.object(context_tools.cfg, "load", return_value=cfg_data), \
         mock.patch.object(
             context_tools.capabilities,
             "get_platform_capabilities",
             return_value={"codebuddy": True, "dev_server": True, "os_label": "Windows", "display_server": "windows"},
         ):
        runtime_env = context_tools._detect_runtime_environment()

    dev_tools = runtime_env.get("dev_tools")
    check(
        "CTX: runtime environment includes dev_tools summary",
        isinstance(dev_tools, dict)
        and dev_tools.get("codebuddy_available") is True
        and dev_tools.get("dev_server_available") is True
        and dev_tools.get("default_dev_server") == "prod"
        and [s["name"] for s in dev_tools.get("configured_dev_servers", [])] == ["prod", "staging"],
        str(dev_tools),
    )
    serialized = json.dumps(dev_tools or {})
    configured_servers = (dev_tools or {}).get("configured_dev_servers", [])
    check(
        "CTX: configured_dev_servers omit identity_file fields",
        "identity_file" not in serialized
        and all("identity_file" not in s for s in configured_servers),
    )


def main() -> int:
    print("=" * 64)
    print("DEV TOOLS SUITE (CodeBuddy CLI + Remote SSH Dev Server)")
    print("=" * 64)

    _check_config_dev_tools()
    _check_parse_ssh_server_spec()
    _check_get_allowed_ssh_servers()
    _check_normalize_ssh_server_entry()
    _check_web_allowed_ssh_servers_ui()
    _check_registry_and_policy()
    _check_capabilities_dev_tools()
    _check_runtime_environment_dev_tools()
    with tempfile.TemporaryDirectory(prefix="gpa_dev_tools_") as tmp_dir:
        td = Path(tmp_dir)
        asyncio.run(_check_supervisor_argv_stdin(td))
        asyncio.run(_check_supervisor_cleanup_files(td))
        _check_ssh_secrets_store(td)
        _check_codebuddy_helpers(td)
        _check_dev_server_helpers(td)
        _check_dev_server_password_argv()
        _check_remote_scripts(td)

    print()
    passed = sum(_RESULTS)
    total = len(_RESULTS)
    print(f"TOTAL: {passed}/{total} passed")
    return 0 if all(_RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
