"""Remote SSH development MCP tools: list, read, write, edit, search, exec, and transfer on remote SSH dev servers."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path

from mcp.types import ToolAnnotations

import config
import platform_os as pos
import process_supervisor
import security

RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)
RW = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True)

_WINDOWS_SSH_NOISE_RE = re.compile(r"^close - IO is still pending on closed socket\..*$")


def _resolve_server(server: str = "", config_data: dict | None = None) -> tuple[str, dict]:
    """Resolve the requested (or default) allowed SSH server entry from configuration."""
    cfg_data = config_data if config_data is not None else config.load()
    default_server, servers = config.get_allowed_ssh_servers(cfg_data)
    available = ", ".join(sorted(str(name) for name in servers.keys())) or "(none)"
    selected = (server or "").strip() or default_server
    if not servers or not selected:
        raise ValueError(
            "No allowed SSH servers configured. Add entries under Dashboard -> Security -> "
            "Allowed SSH Servers (security.access_scope.allowed_ssh_servers)."
        )
    if selected not in servers:
        raise ValueError(
            f"SSH server {selected!r} is not in Allowed SSH Servers. Available: {available}"
        )
    entry = servers.get(selected)
    if not isinstance(entry, dict):
        raise ValueError(
            f"SSH server {selected!r} has invalid configuration. Available: {available}"
        )
    host = str(entry.get("host", "") or "").strip()
    if not host:
        raise ValueError(f"SSH server {selected!r} has an empty host. Available: {available}")
    return selected, entry


def _build_ssh_env() -> dict[str, str]:
    """Build a filtered subprocess environment with SSH-related variables forwarded."""
    env = pos.filter_subprocess_env()
    for key in ("HOMEDRIVE", "HOMEPATH", "SSH_AUTH_SOCK"):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def _build_ssh_base_argv(srv: dict) -> list[str]:
    """Build the common SSH client argv prefix for a dev server entry."""
    ssh_exe = shutil.which("ssh")
    if not ssh_exe:
        raise RuntimeError("SSH client executable 'ssh' was not found on PATH.")
    host = str(srv.get("host", "") or "").strip()
    user = str(srv.get("user", "") or "").strip()
    try:
        port = int(srv.get("port", 22) or 22)
    except (TypeError, ValueError):
        port = 22
    try:
        connect_timeout = int(srv.get("connect_timeout", 10) or 10)
    except (TypeError, ValueError):
        connect_timeout = 10
    argv = [
        ssh_exe,
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={connect_timeout}",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "-T",
        "-p",
        str(port),
    ]
    identity_file = str(srv.get("identity_file", "") or "").strip()
    if identity_file:
        argv.extend(["-i", identity_file])
    extra_options = srv.get("extra_ssh_options") or []
    if isinstance(extra_options, (list, tuple)):
        for opt in extra_options:
            text = str(opt).strip()
            if text:
                argv.append(text)
    argv.append(f"{user}@{host}" if user else host)
    return argv


def _create_temp_pwfile(password: str) -> Path:
    """Write a password to a temporary file and return its path."""
    with tempfile.NamedTemporaryFile(
        mode="wb", prefix=".gpa_pw_", suffix=".txt", delete=False
    ) as fh:
        fh.write((password + "\n").encode("utf-8"))
        tmp_path = fh.name
    if os.name != "nt":
        os.chmod(tmp_path, 0o600)
    return Path(tmp_path)


def _unlink_silent(path: Path | None) -> None:
    """Remove a temporary file if it exists, ignoring errors."""
    if path is None:
        return
    try:
        path.unlink()
    except OSError:
        pass


def _ssh_target_params(srv: dict) -> tuple[str, int, int, str]:
    """Extract host, port, connect timeout, and identity file from a server entry."""
    host = str(srv.get("host", "") or "").strip()
    try:
        port = int(srv.get("port", 22) or 22)
    except (TypeError, ValueError):
        port = 22
    try:
        connect_timeout = int(srv.get("connect_timeout", 10) or 10)
    except (TypeError, ValueError):
        connect_timeout = 10
    identity_file = str(srv.get("identity_file", "") or "").strip()
    return host, port, connect_timeout, identity_file


def _extra_ssh_options(srv: dict) -> list[str]:
    """Return the normalized list of extra SSH options for a server entry."""
    extra_options = srv.get("extra_ssh_options") or []
    result: list[str] = []
    if isinstance(extra_options, (list, tuple)):
        for opt in extra_options:
            text = str(opt).strip()
            if text:
                result.append(text)
    return result


def _build_ssh_exec_argv(
    srv: dict,
    srv_name: str,
    remote_cmd_args: list[str],
    password: str = "",
) -> tuple[list[str], Path | None]:
    """Build the SSH exec argv and an optional temporary password file path."""
    if not password:
        return _build_ssh_base_argv(srv) + ["--"] + remote_cmd_args, None
    host, port, _connect_timeout, identity_file = _ssh_target_params(srv)
    user = str(srv.get("user", "") or "").strip()
    target = f"{user}@{host}" if user else host
    if pos.IS_WINDOWS and shutil.which("plink"):
        plink_exe = shutil.which("plink")
        pw_file = _create_temp_pwfile(password)
        argv = [
            plink_exe,
            "-ssh",
            "-batch",
            "-T",
            "-P",
            str(port),
            "-pwfile",
            str(pw_file),
        ]
        if identity_file:
            argv.extend(["-i", identity_file])
        argv.append(target)
        argv.extend(remote_cmd_args)
        return argv, pw_file
    sshpass_exe = shutil.which("sshpass")
    ssh_exe = shutil.which("ssh")
    if sshpass_exe and ssh_exe:
        pw_file = _create_temp_pwfile(password)
        argv = [
            sshpass_exe,
            "-f",
            str(pw_file),
            ssh_exe,
            "-o",
            "BatchMode=no",
            "-o",
            f"ConnectTimeout={_connect_timeout}",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
            "-T",
            "-p",
            str(port),
        ]
        if identity_file:
            argv.extend(["-i", identity_file])
        argv.extend(_extra_ssh_options(srv))
        argv.extend([target, "--"])
        argv.extend(remote_cmd_args)
        return argv, pw_file
    raise RuntimeError(
        "Password-authenticated SSH requires PuTTY 'plink' on Windows or 'sshpass' on "
        "Linux/macOS. Install it or clear the server password in Dashboard to use SSH keys."
    )


def _build_scp_argv(
    srv: dict,
    srv_name: str,
    direction: str,
    remote_spec: str,
    local_path: str,
    recursive: bool,
    password: str = "",
) -> tuple[list[str], Path | None]:
    """Build the SCP argv and an optional temporary password file path."""
    host, port, connect_timeout, identity_file = _ssh_target_params(srv)
    if not password:
        scp_exe = shutil.which("scp")
        if not scp_exe:
            raise RuntimeError("SCP client executable 'scp' was not found on PATH.")
        argv = [
            scp_exe,
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={connect_timeout}",
            "-P",
            str(port),
        ]
        if recursive:
            argv.append("-r")
        if identity_file:
            argv.extend(["-i", identity_file])
        argv.extend(_extra_ssh_options(srv))
        if direction == "pull":
            argv.extend([remote_spec, local_path])
        else:
            argv.extend([local_path, remote_spec])
        return argv, None
    if pos.IS_WINDOWS and shutil.which("pscp"):
        pscp_exe = shutil.which("pscp")
        pw_file = _create_temp_pwfile(password)
        argv = [
            pscp_exe,
            "-batch",
            "-P",
            str(port),
            "-pwfile",
            str(pw_file),
        ]
        if recursive:
            argv.append("-r")
        if identity_file:
            argv.extend(["-i", identity_file])
        if direction == "pull":
            argv.extend([remote_spec, local_path])
        else:
            argv.extend([local_path, remote_spec])
        return argv, pw_file
    sshpass_exe = shutil.which("sshpass")
    scp_exe = shutil.which("scp")
    if sshpass_exe and scp_exe:
        pw_file = _create_temp_pwfile(password)
        argv = [
            sshpass_exe,
            "-f",
            str(pw_file),
            scp_exe,
            "-o",
            "BatchMode=no",
            "-o",
            f"ConnectTimeout={connect_timeout}",
            "-P",
            str(port),
        ]
        if recursive:
            argv.append("-r")
        if identity_file:
            argv.extend(["-i", identity_file])
        argv.extend(_extra_ssh_options(srv))
        if direction == "pull":
            argv.extend([remote_spec, local_path])
        else:
            argv.extend([local_path, remote_spec])
        return argv, pw_file
    raise RuntimeError(
        "Password-authenticated SCP requires PuTTY 'pscp' on Windows or 'sshpass' on "
        "Linux/macOS. Install it or clear the server password in Dashboard to use SSH keys."
    )


def _clean_ssh_stderr(stderr: str) -> str:
    """Strip harmless Windows OpenSSH shutdown noise from stderr."""
    if not stderr:
        return ""
    kept = [
        line
        for line in str(stderr).splitlines()
        if not _WINDOWS_SSH_NOISE_RE.match(line.strip())
    ]
    return "\n".join(kept).strip()


_SSH_PY_BOOTSTRAP = (
    "'import json,sys;"
    'd=json.loads(sys.stdin.buffer.read().decode("utf-8"));'
    'exec(compile(d["code"],"<remote>","exec"),{"__payload__":d["payload"]})\''
)


def _run_remote_python(
    srv: dict,
    remote_code: str,
    payload: dict,
    timeout: int = 30,
    srv_name: str = "",
) -> dict:
    """Run a Python snippet on the remote server over SSH and parse its JSON result."""
    effective_name = srv_name or str(srv.get("name", "") or "")
    password = config.get_ssh_password(effective_name) if effective_name else ""
    argv, pw_file = _build_ssh_exec_argv(
        srv,
        effective_name,
        ["python3", "-c", _SSH_PY_BOOTSTRAP],
        password=password,
    )
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if pos.IS_WINDOWS else 0
    try:
        try:
            proc = subprocess.run(
                argv,
                input=json.dumps(
                    {"code": remote_code, "payload": payload}, ensure_ascii=False
                ).encode("utf-8"),
                capture_output=True,
                timeout=timeout,
                env=_build_ssh_env(),
                creationflags=creationflags,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                f"Remote python command timed out after {timeout}s"
            ) from exc
        except OSError as exc:
            raise RuntimeError(f"Failed to execute SSH command: {exc}") from exc
    finally:
        _unlink_silent(pw_file)

    stdout = (proc.stdout or b"").decode("utf-8", errors="replace")
    stderr = _clean_ssh_stderr((proc.stderr or b"").decode("utf-8", errors="replace"))
    if proc.returncode != 0:
        detail = stderr or stdout.strip() or "no output"
        raise RuntimeError(f"Remote python command failed (exit={proc.returncode}): {detail}")
    text = stdout.strip()
    if not text:
        detail = f"; stderr: {stderr}" if stderr else ""
        raise RuntimeError(f"Remote python returned no output{detail}")
    try:
        result = json.loads(text)
    except ValueError as exc:
        detail = f"; stderr: {stderr}" if stderr else ""
        raise RuntimeError(
            f"Failed to parse remote JSON output: {exc}; stdout={text[:500]!r}{detail}"
        ) from exc
    if not isinstance(result, dict):
        raise RuntimeError(f"Remote python returned non-object JSON: {type(result).__name__}")
    return result


_REMOTE_PRELUDE = r'''
import json, os, stat, sys, tempfile

def _resolve_path(path, default_cwd):
    path = path or ""
    if path == "":
        return os.path.abspath(os.path.expanduser(default_cwd or "~"))
    if path == "~" or path.startswith("~/"):
        return os.path.abspath(os.path.expanduser(path))
    if os.path.isabs(path):
        return os.path.abspath(path)
    return os.path.abspath(os.path.join(os.path.expanduser(default_cwd or "~"), path))

def _load_payload():
    if "__payload__" in globals():
        return globals()["__payload__"]
    raw = sys.stdin.buffer.read().decode("utf-8")
    return json.loads(raw) if raw.strip() else {}

def _emit(obj):
    sys.stdout.buffer.write(json.dumps(obj, ensure_ascii=False).encode("utf-8"))
    sys.stdout.buffer.flush()

def _atomic_write_bytes(target, data, mode):
    parent = os.path.dirname(target) or "."
    tmp_path = None
    with tempfile.NamedTemporaryFile(mode="wb", dir=parent, prefix=".gpa_tmp_", delete=False) as fh:
        tmp_path = fh.name
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    try:
        if mode is not None:
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
'''

_REMOTE_LIST_DIR_CODE = _REMOTE_PRELUDE + r'''
def _main():
    payload = _load_payload()
    target = _resolve_path(payload.get("path", ""), payload.get("default_cwd", "~"))
    if not os.path.exists(target):
        return {"ok": False, "error": "Path not found: " + target}
    if not os.path.isdir(target):
        return {"ok": False, "error": "Not a directory: " + target}
    show_hidden = bool(payload.get("show_hidden", False))
    max_entries = int(payload.get("max_entries", 200) or 200)
    items = []
    with os.scandir(target) as it:
        for entry in it:
            name = entry.name
            if not show_hidden and name.startswith("."):
                continue
            try:
                is_dir = entry.is_dir(follow_symlinks=True)
            except OSError:
                is_dir = False
            size = 0
            if not is_dir:
                try:
                    size = entry.stat(follow_symlinks=True).st_size
                except OSError:
                    size = 0
            items.append({"name": name, "is_dir": is_dir, "size": size})
    items.sort(key=lambda e: (0 if e["is_dir"] else 1, e["name"].lower(), e["name"]))
    total = len(items)
    return {"ok": True, "path": target, "total": total, "entries": items[:max_entries]}

try:
    _emit(_main())
except Exception as exc:
    _emit({"ok": False, "error": str(exc)})
'''

_REMOTE_READ_FILE_CODE = _REMOTE_PRELUDE + r'''
def _main():
    payload = _load_payload()
    target = _resolve_path(payload.get("path", ""), payload.get("default_cwd", "~"))
    if not os.path.exists(target):
        return {"ok": False, "error": "File not found: " + target}
    if not os.path.isfile(target):
        return {"ok": False, "error": "Not a regular file: " + target}
    size = os.path.getsize(target)
    if size > 20 * 1024 * 1024:
        return {
            "ok": False,
            "error": "File is too large (%d bytes; max 20 MB for read/edit). Use remote_exec (head/tail/sed) or remote_transfer instead." % size,
        }
    with open(target, "rb") as fh:
        head = fh.read(8192)
        if b"\x00" in head:
            return {"ok": False, "error": "Refusing to read binary file (NUL byte detected): " + target}
        raw = head + fh.read()
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    total = len(lines)
    start = int(payload.get("start_line", 1) or 1)
    if start < 1:
        start = 1
    end = int(payload.get("end_line", 0) or 0)
    max_lines = int(payload.get("max_lines", 400) or 400)
    if max_lines < 1:
        max_lines = 1
    if max_lines > 2000:
        max_lines = 2000
    if end <= 0 or end > total:
        end = total
    if total == 0 or start > end:
        return {
            "ok": True,
            "path": target,
            "bytes": len(raw),
            "total_lines": total,
            "start": 0,
            "end": 0,
            "lines": [],
        }
    limit_end = min(end, start + max_lines - 1)
    sliced = lines[start - 1:limit_end]
    return {
        "ok": True,
        "path": target,
        "bytes": len(raw),
        "total_lines": total,
        "start": start,
        "end": start + len(sliced) - 1,
        "lines": sliced,
    }

try:
    _emit(_main())
except Exception as exc:
    _emit({"ok": False, "error": str(exc)})
'''

_REMOTE_WRITE_FILE_CODE = _REMOTE_PRELUDE + r'''
def _main():
    payload = _load_payload()
    target = _resolve_path(payload.get("path", ""), payload.get("default_cwd", "~"))
    content = payload.get("content", "")
    if not isinstance(content, str):
        return {"ok": False, "error": "content must be a string"}
    data = content.encode("utf-8")
    max_bytes = int(payload.get("max_bytes", 0) or 0)
    if max_bytes > 0 and len(data) > max_bytes:
        return {
            "ok": False,
            "error": "Write size (%d bytes) exceeds max_write_bytes limit (%d bytes)." % (len(data), max_bytes),
        }
    overwrite = bool(payload.get("overwrite", True))
    create_dirs = bool(payload.get("create_dirs", True))
    if os.path.isdir(target):
        return {"ok": False, "error": "Target path is a directory: " + target}
    existed = os.path.exists(target)
    if existed and not overwrite:
        return {"ok": False, "error": "File already exists and overwrite=false: " + target}
    parent = os.path.dirname(target) or "."
    if not os.path.isdir(parent):
        if create_dirs:
            os.makedirs(parent, exist_ok=True)
        else:
            return {"ok": False, "error": "Parent directory does not exist: " + parent}
    mode = None
    if existed:
        mode = stat.S_IMODE(os.stat(target).st_mode)
    _atomic_write_bytes(target, data, mode)
    return {"ok": True, "path": target, "bytes": len(data), "overwritten": existed}

try:
    _emit(_main())
except Exception as exc:
    _emit({"ok": False, "error": str(exc)})
'''

_REMOTE_EDIT_FILE_CODE = _REMOTE_PRELUDE + r'''
import difflib

def _main():
    payload = _load_payload()
    target = _resolve_path(payload.get("path", ""), payload.get("default_cwd", "~"))
    old_text = payload.get("old_text", "")
    new_text = payload.get("new_text", "")
    replace_all = bool(payload.get("replace_all", False))
    if not isinstance(old_text, str) or old_text == "":
        return {"ok": False, "error": "old_text must not be empty."}
    if not isinstance(new_text, str):
        return {"ok": False, "error": "new_text must be a string."}
    if not os.path.exists(target):
        return {"ok": False, "error": "File not found: " + target}
    if not os.path.isfile(target):
        return {"ok": False, "error": "Not a regular file: " + target}
    size = os.path.getsize(target)
    if size > 20 * 1024 * 1024:
        return {
            "ok": False,
            "error": "File is too large (%d bytes; max 20 MB for read/edit). Use remote_exec (head/tail/sed) or remote_transfer instead." % size,
        }
    with open(target, "rb") as fh:
        head = fh.read(8192)
        if b"\x00" in head:
            return {"ok": False, "error": "Refusing to edit binary file: " + target}
        raw = head + fh.read()
    try:
        original = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return {"ok": False, "error": "File is not valid UTF-8: %s" % exc}
    count = original.count(old_text)
    if count == 0:
        return {"ok": False, "error": "old_text not found in file: " + target}
    if count > 1 and not replace_all:
        return {
            "ok": False,
            "error": "old_text matched %d times; set replace_all=true or provide more context." % count,
        }
    if replace_all:
        updated = original.replace(old_text, new_text)
        replacements = count
    else:
        updated = original.replace(old_text, new_text, 1)
        replacements = 1
    mode = stat.S_IMODE(os.stat(target).st_mode)
    _atomic_write_bytes(target, updated.encode("utf-8"), mode)
    diff_lines = list(difflib.unified_diff(
        original.splitlines(),
        updated.splitlines(),
        fromfile="a/" + target,
        tofile="b/" + target,
        lineterm="",
    ))
    total_diff_lines = len(diff_lines)
    truncated = total_diff_lines > 120
    if truncated:
        diff_lines = diff_lines[:120]
    return {
        "ok": True,
        "path": target,
        "replacements": replacements,
        "diff": "\n".join(diff_lines),
        "diff_truncated": truncated,
        "diff_lines": total_diff_lines,
    }

try:
    _emit(_main())
except Exception as exc:
    _emit({"ok": False, "error": str(exc)})
'''


_REMOTE_SEARCH_CODE = _REMOTE_PRELUDE + r'''
import queue, re, shutil, subprocess, threading, time

def _build_search_pattern(query, case_sensitive, literal):
    flags = 0 if case_sensitive else re.IGNORECASE
    if literal:
        return re.compile(re.escape(query), flags)
    return re.compile(query, flags)

def _stop_search_process(proc):
    try:
        proc.terminate()
    except OSError:
        pass
    try:
        proc.wait(timeout=2)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=5)
    except (subprocess.TimeoutExpired, OSError):
        pass

def _exec_search_bounded(argv, max_results, timeout, filter_fn=None):
    deadline = time.monotonic() + timeout
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as exc:
        return {
            "matches": [],
            "truncated": False,
            "error": "Failed to run search command: %s" % exc,
            "note": "",
        }
    line_queue = queue.Queue(maxsize=256)
    stop_event = threading.Event()
    stderr_limit = 16384
    stderr_buffer = bytearray()
    stderr_lock = threading.Lock()

    def _drain_stderr():
        # Continuously drain stderr so the child never blocks on a full OS pipe buffer.
        try:
            while True:
                chunk = proc.stderr.read(4096)
                if not chunk:
                    break
                with stderr_lock:
                    remaining = stderr_limit - len(stderr_buffer)
                    if remaining > 0:
                        stderr_buffer.extend(chunk[:remaining])
        except (OSError, ValueError):
            pass

    stderr_reader = threading.Thread(target=_drain_stderr, daemon=True)
    stderr_reader.start()

    def _reader():
        try:
            for raw_line in iter(proc.stdout.readline, b""):
                if stop_event.is_set():
                    break
                while not stop_event.is_set():
                    try:
                        line_queue.put(raw_line, timeout=0.1)
                        break
                    except queue.Full:
                        continue
                if stop_event.is_set():
                    break
        except (OSError, ValueError):
            pass
        finally:
            try:
                line_queue.put(None, timeout=0.25)
            except queue.Full:
                pass

    reader = threading.Thread(target=_reader, daemon=True)
    reader.start()
    matches = []
    truncated = False
    timed_out = False
    terminated_early = False

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
            break
        try:
            raw_line = line_queue.get(timeout=min(remaining, 0.25))
        except queue.Empty:
            continue
        if raw_line is None:
            break
        line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
        if not line:
            continue
        if filter_fn is not None and not filter_fn(line):
            continue
        matches.append(line)
        if len(matches) > max_results:
            truncated = True
            matches = matches[:max_results]
            terminated_early = True
            break

    if timed_out or terminated_early:
        stop_event.set()
        _stop_search_process(proc)
    else:
        try:
            proc.wait(timeout=max(0.1, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            timed_out = True
            _stop_search_process(proc)

    try:
        stderr_reader.join(timeout=0.5)
    except RuntimeError:
        pass

    error = ""
    note = ""
    if timed_out:
        if not matches:
            error = "Search timed out after %ss" % timeout
            truncated = False
        else:
            truncated = True
            note = "Search timed out after %ss; showing partial results." % timeout
    elif not terminated_early and proc.returncode not in (0, 1):
        with stderr_lock:
            err_text = bytes(stderr_buffer).decode("utf-8", errors="replace").strip()
        engine_name = os.path.basename(argv[0]) if argv else "search"
        error = err_text or "%s failed (exit=%s)" % (engine_name, proc.returncode)

    try:
        reader.join(timeout=0.5)
    except RuntimeError:
        pass
    for stream in (proc.stdout, proc.stderr):
        try:
            if stream is not None:
                stream.close()
        except OSError:
            pass

    return {"matches": matches, "truncated": truncated, "error": error, "note": note}

def _main():
    payload = _load_payload()
    target = _resolve_path(payload.get("path", ""), payload.get("default_cwd", "~"))
    if not os.path.exists(target):
        return {"ok": False, "error": "Path not found: " + target}
    query = payload.get("query", "")
    if not isinstance(query, str) or query == "":
        return {"ok": False, "error": "query must not be empty."}
    glob_pat = payload.get("glob", "") or ""
    try:
        max_results = int(payload.get("max_results", 100) or 100)
    except (TypeError, ValueError):
        max_results = 100
    if max_results < 1:
        max_results = 1
    if max_results > 500:
        max_results = 500
    case_sensitive = bool(payload.get("case_sensitive", True))
    literal = bool(payload.get("literal", False))
    filename_only = bool(payload.get("filename_only", False))
    try:
        timeout = int(payload.get("timeout", 30) or 30)
    except (TypeError, ValueError):
        timeout = 30
    if timeout < 5:
        timeout = 5
    if timeout > 120:
        timeout = 120
    normalized = target.replace("\\", "/")
    inside_out = normalized.endswith("/out") or "/out/" in normalized
    rg = shutil.which("rg")
    try:
        pattern = _build_search_pattern(query, case_sensitive, literal)
    except re.error as exc:
        return {"ok": False, "error": "Invalid regular expression: %s" % exc}

    if filename_only:
        matches = []
        truncated = False
        engine = ""
        note = ""
        if rg:
            engine = "rg"
            argv = [rg, "--files", "--glob", "!.git/**"]
            if not inside_out:
                argv.extend(["--glob", "!out/**"])
            if glob_pat:
                argv.extend(["--glob", glob_pat])
            argv.extend(["--", target])
            res = _exec_search_bounded(
                argv,
                max_results,
                timeout,
                filter_fn=lambda line: bool(pattern.search(os.path.basename(line))),
            )
            if res["error"]:
                return {"ok": False, "error": res["error"]}
            matches = res["matches"]
            truncated = res["truncated"]
            note = res["note"]
        else:
            engine = "os.walk"
            if os.path.isfile(target):
                if pattern.search(os.path.basename(target)):
                    matches.append(target)
            else:
                for root, dirs, files in os.walk(target):
                    dirs[:] = [
                        d for d in dirs
                        if d != ".git" and (inside_out or d != "out")
                    ]
                    files.sort()
                    for fname in files:
                        if pattern.search(fname):
                            if len(matches) >= max_results:
                                truncated = True
                                break
                            matches.append(os.path.join(root, fname))
                    if truncated:
                        break
        result_obj = {
            "ok": True,
            "target": target,
            "mode": "filename",
            "engine": engine,
            "results": matches,
            "truncated": truncated,
        }
        if note:
            result_obj["note"] = note
        return result_obj

    if rg:
        engine = "rg"
        argv = [rg, "--line-number", "--no-heading", "--color", "never"]
        if literal:
            argv.append("-F")
        if not case_sensitive:
            argv.append("-i")
        argv.extend(["--glob", "!.git/**"])
        if not inside_out:
            argv.extend(["--glob", "!out/**"])
        if glob_pat:
            argv.extend(["--glob", glob_pat])
        argv.extend(["--", query, target])
    else:
        engine = "grep"
        argv = ["grep", "-rn"]
        if literal:
            argv.append("-F")
        if not case_sensitive:
            argv.append("-i")
        argv.append("--exclude-dir=.git")
        if not inside_out:
            argv.append("--exclude-dir=out")
        if glob_pat:
            argv.append("--include=" + glob_pat)
        argv.extend(["--", query, target])
    res = _exec_search_bounded(argv, max_results, timeout)
    if res["error"]:
        return {"ok": False, "error": res["error"]}
    result_obj = {
        "ok": True,
        "target": target,
        "mode": "content",
        "engine": engine,
        "results": res["matches"],
        "truncated": res["truncated"],
    }
    if res["note"]:
        result_obj["note"] = res["note"]
    return result_obj

try:
    _emit(_main())
except Exception as exc:
    _emit({"ok": False, "error": str(exc)})
'''


def register(mcp) -> None:
    @mcp.tool(annotations=RO, structured_output=False)
    def remote_list_dir(
        path: str = "",
        max_entries: int = 200,
        show_hidden: bool = False,
        server: str = "",
    ) -> str:
        """List a directory on a configured remote SSH dev server (dirs first, sorted)."""
        try:
            srv_name, srv = _resolve_server(server)
        except ValueError as exc:
            return f"ERROR: {exc}"
        try:
            limit = max(1, min(int(max_entries), 1000))
        except (TypeError, ValueError):
            limit = 200
        payload = {
            "path": path,
            "default_cwd": srv.get("default_cwd", "~"),
            "max_entries": limit,
            "show_hidden": bool(show_hidden),
        }
        try:
            result = _run_remote_python(srv, _REMOTE_LIST_DIR_CODE, payload, srv_name=srv_name)
        except RuntimeError as exc:
            return f"ERROR: {exc}"
        if not result.get("ok"):
            return security.sanitize_output(
                f"ERROR: {result.get('error', 'remote_list_dir failed')}"
            )
        entries = result.get("entries") or []
        total = int(result.get("total", len(entries)) or 0)
        lines = [
            f"Server: {srv_name}",
            f"Directory: {result.get('path', '')}",
            f"Entries: {total} (showing {len(entries)})",
        ]
        if total > len(entries):
            lines.append(f"Truncated: showing first {len(entries)} of {total} entries")
        if not entries:
            lines.append("(empty)")
        for entry in entries:
            name = entry.get("name", "")
            if entry.get("is_dir"):
                lines.append(f"{'[DIR]':>10}  {name}")
            else:
                try:
                    size = int(entry.get("size", 0) or 0)
                except (TypeError, ValueError):
                    size = 0
                lines.append(f"{size:>10}  {name}")
        return security.sanitize_output("\n".join(lines))

    @mcp.tool(annotations=RO, structured_output=False)
    def remote_read_file(
        path: str,
        start_line: int = 1,
        end_line: int = 0,
        max_lines: int = 400,
        server: str = "",
    ) -> str:
        """Read a UTF-8 text file from a remote SSH dev server with numbered lines."""
        try:
            srv_name, srv = _resolve_server(server)
        except ValueError as exc:
            return f"ERROR: {exc}"
        try:
            start = max(1, int(start_line))
        except (TypeError, ValueError):
            start = 1
        try:
            end = int(end_line)
        except (TypeError, ValueError):
            end = 0
        try:
            limit = max(1, min(int(max_lines), 2000))
        except (TypeError, ValueError):
            limit = 400
        if end > 0 and end < start:
            return "ERROR: end_line must be >= start_line (or 0 to read to EOF)."
        payload = {
            "path": path,
            "default_cwd": srv.get("default_cwd", "~"),
            "start_line": start,
            "end_line": end,
            "max_lines": limit,
        }
        try:
            result = _run_remote_python(srv, _REMOTE_READ_FILE_CODE, payload, srv_name=srv_name)
        except RuntimeError as exc:
            return f"ERROR: {exc}"
        if not result.get("ok"):
            return security.sanitize_output(
                f"ERROR: {result.get('error', 'remote_read_file failed')}"
            )
        body_lines = result.get("lines") or []
        total = int(result.get("total_lines", 0) or 0)
        first = int(result.get("start", 0) or 0)
        last = int(result.get("end", 0) or 0)
        header = [
            f"Server: {srv_name}",
            f"Path: {result.get('path', '')}",
            f"Bytes: {int(result.get('bytes', 0) or 0)}",
            f"Total lines: {total}",
            f"Range: {first}-{last}" if body_lines else "Range: (empty)",
        ]
        numbered = [
            f"{first + idx:>6}: {line}" for idx, line in enumerate(body_lines)
        ]
        return security.sanitize_output("\n".join(header + numbered))

    @mcp.tool(annotations=RW, structured_output=False)
    def remote_write_file(
        path: str,
        content: str,
        create_dirs: bool = True,
        overwrite: bool = True,
        server: str = "",
    ) -> str:
        """Write UTF-8 content to a remote file atomically, preserving mode on overwrite.

        When `codebuddy_run` is available on this host, web Gemini should delegate
        remote code writing/editing to `codebuddy_run` (which uses `dev_ssh_cli.py`)
        rather than writing code directly. Direct `remote_write_file` is a fallback
        for when `codebuddy_run` is unavailable; prefer `remote_read_file`,
        `remote_search_code`, `remote_list_dir`, and `remote_exec` for independent
        auditing and verification.
        """
        cfg = config.load()
        try:
            srv_name, srv = _resolve_server(server, cfg)
        except ValueError as exc:
            return f"ERROR: {exc}"
        if not isinstance(content, str):
            return "ERROR: content must be a string."
        raw_bytes = content.encode("utf-8")
        server_cfg = cfg.get("server") or {}
        try:
            max_write_bytes = int(server_cfg.get("max_write_bytes", 10485760) or 10485760)
        except (TypeError, ValueError):
            max_write_bytes = 10485760
        security.audit_log(
            "remote_write_file",
            (
                f"server={srv_name} path={path} bytes={len(raw_bytes)} "
                f"create_dirs={bool(create_dirs)} overwrite={bool(overwrite)}"
            ),
        )
        if len(raw_bytes) > max_write_bytes:
            return (
                f"ERROR: Write size ({len(raw_bytes)} bytes) exceeds "
                f"max_write_bytes limit ({max_write_bytes} bytes)."
            )
        payload = {
            "path": path,
            "default_cwd": srv.get("default_cwd", "~"),
            "content": content,
            "create_dirs": bool(create_dirs),
            "overwrite": bool(overwrite),
            "max_bytes": max_write_bytes,
        }
        try:
            result = _run_remote_python(srv, _REMOTE_WRITE_FILE_CODE, payload, srv_name=srv_name)
        except RuntimeError as exc:
            return f"ERROR: {exc}"
        if not result.get("ok"):
            return security.sanitize_output(
                f"ERROR: {result.get('error', 'remote_write_file failed')}"
            )
        action = "overwrote" if result.get("overwritten") else "created"
        return security.sanitize_output(
            f"OK: {action} {result.get('path', '')} "
            f"({int(result.get('bytes', 0) or 0)} bytes, server={srv_name})"
        )

    @mcp.tool(annotations=RW, structured_output=False)
    def remote_edit_file(
        path: str,
        old_text: str,
        new_text: str,
        replace_all: bool = False,
        server: str = "",
    ) -> str:
        """Replace exact text in a remote file atomically and return a unified diff preview.

        When `codebuddy_run` is available on this host, web Gemini should delegate
        remote code writing/editing to `codebuddy_run` (which uses `dev_ssh_cli.py`)
        rather than editing code directly. Direct `remote_edit_file` is a fallback
        for when `codebuddy_run` is unavailable; prefer `remote_read_file`,
        `remote_search_code`, `remote_list_dir`, and `remote_exec` for independent
        auditing and verification.
        """
        cfg = config.load()
        try:
            srv_name, srv = _resolve_server(server, cfg)
        except ValueError as exc:
            return f"ERROR: {exc}"
        if not isinstance(old_text, str) or old_text == "":
            return "ERROR: old_text must not be empty."
        if not isinstance(new_text, str):
            return "ERROR: new_text must be a string."
        security.audit_log(
            "remote_edit_file",
            (
                f"server={srv_name} path={path} replace_all={bool(replace_all)} "
                f"old_len={len(old_text)} new_len={len(new_text)}"
            ),
        )
        payload = {
            "path": path,
            "default_cwd": srv.get("default_cwd", "~"),
            "old_text": old_text,
            "new_text": new_text,
            "replace_all": bool(replace_all),
        }
        try:
            result = _run_remote_python(srv, _REMOTE_EDIT_FILE_CODE, payload, srv_name=srv_name)
        except RuntimeError as exc:
            return f"ERROR: {exc}"
        if not result.get("ok"):
            return security.sanitize_output(
                f"ERROR: {result.get('error', 'remote_edit_file failed')}"
            )
        lines = [
            f"OK: replaced {int(result.get('replacements', 0) or 0)} occurrence(s) "
            f"in {result.get('path', '')} (server={srv_name})"
        ]
        diff_text = str(result.get("diff", "") or "")
        if diff_text:
            lines.append("--- diff preview ---")
            lines.append(diff_text)
            if result.get("diff_truncated"):
                lines.append("... [diff truncated]")
        else:
            lines.append("(no textual diff)")
        return security.sanitize_output("\n".join(lines))

    @mcp.tool(annotations=RO, structured_output=False)
    def remote_search_code(
        query: str,
        path: str = "",
        glob: str = "",
        max_results: int = 100,
        case_sensitive: bool = True,
        literal: bool = False,
        filename_only: bool = False,
        timeout: int = 30,
        server: str = "",
    ) -> str:
        """Search file contents or filenames on a remote SSH dev server."""
        if not isinstance(query, str) or not query:
            return "ERROR: query must not be empty."
        try:
            srv_name, srv = _resolve_server(server)
        except ValueError as exc:
            return f"ERROR: {exc}"
        try:
            result_limit = max(1, min(int(max_results), 500))
        except (TypeError, ValueError):
            result_limit = 100
        try:
            effective_timeout = max(5, min(int(timeout), 120))
        except (TypeError, ValueError):
            effective_timeout = 30
        payload = {
            "path": path,
            "default_cwd": srv.get("default_cwd", "~"),
            "query": query,
            "glob": glob or "",
            "max_results": result_limit,
            "case_sensitive": bool(case_sensitive),
            "literal": bool(literal),
            "filename_only": bool(filename_only),
            "timeout": effective_timeout,
        }
        try:
            result = _run_remote_python(
                srv, _REMOTE_SEARCH_CODE, payload, timeout=effective_timeout + 5, srv_name=srv_name
            )
        except RuntimeError as exc:
            return f"ERROR: {exc}"
        if not result.get("ok"):
            return security.sanitize_output(
                f"ERROR: {result.get('error', 'remote_search_code failed')}"
            )
        results = [str(line) for line in (result.get("results") or [])]
        truncated = bool(result.get("truncated"))
        lines = [
            f"Server: {srv_name}",
            f"Target: {result.get('target', '')}",
            f"Mode: {result.get('mode', '')} ({result.get('engine', '')})",
            f"Results: {len(results)}" + (" (truncated)" if truncated else ""),
        ]
        if truncated:
            lines.append(
                f"Truncated: showing first {len(results)} results (limit={result_limit})"
            )
        note = str(result.get("note", "") or "")
        if note:
            lines.append(f"Note: {note}")
        if not results:
            lines.append("(no matches)")
        lines.extend(results)
        return security.sanitize_output("\n".join(lines))

    @mcp.tool(annotations=RW, structured_output=False)
    async def remote_exec(
        command: str,
        cwd: str = "",
        timeout: int = 60,
        wait_seconds: int = 30,
        server: str = "",
    ) -> str:
        """Execute a shell command on a remote SSH dev server with background handoff."""
        if not isinstance(command, str) or not command.strip():
            return "ERROR: command must not be empty."
        ok, reason = security.check_command(command)
        if not ok:
            return reason if reason.startswith("ERROR:") else f"ERROR: {reason}"
        try:
            effective_timeout = max(5, min(int(timeout), 900))
        except (TypeError, ValueError):
            effective_timeout = 60
        try:
            effective_wait = max(5, min(int(wait_seconds), 110))
        except (TypeError, ValueError):
            effective_wait = 30
        cfg = config.load()
        try:
            srv_name, srv = _resolve_server(server, cfg)
        except ValueError as exc:
            return f"ERROR: {exc}"
        raw_cwd = (cwd or "").strip()
        default_cwd = str(srv.get("default_cwd", "~") or "~")
        if not raw_cwd:
            target_cwd = default_cwd
        elif raw_cwd.startswith("/") or raw_cwd.startswith("~"):
            target_cwd = raw_cwd
        else:
            target_cwd = default_cwd.rstrip("/") + "/" + raw_cwd
        password = config.get_ssh_password(srv_name)
        try:
            ssh_argv, pw_file = _build_ssh_exec_argv(
                srv, srv_name, ["bash", "-s"], password=password
            )
        except RuntimeError as exc:
            return f"ERROR: {exc}"
        script = (
            f"__GPA_CWD={shlex.quote(target_cwd)}\n"
            'case "$__GPA_CWD" in\n'
            '  "~") __GPA_CWD="$HOME" ;;\n'
            '  "~/"*) __GPA_CWD="$HOME/${__GPA_CWD#\\~/}" ;;\n'
            "esac\n"
            'cd -- "$__GPA_CWD" || { echo "ERROR: remote directory not found: $__GPA_CWD" >&2; exit 1; }\n'
            f"{command}\n"
        )
        sup = process_supervisor.get_supervisor()
        try:
            meta = sup.start_job(
                command,
                argv=ssh_argv,
                stdin_data=script.encode("utf-8"),
                label=f"ssh:{srv_name}:{command[:40]}",
                hard_timeout=effective_timeout,
                check_security=False,
                env=_build_ssh_env(),
                cleanup_files=[pw_file] if pw_file is not None else None,
            )
        except Exception as exc:
            _unlink_silent(pw_file)
            return f"ERROR: failed to start remote command: {exc}"
        pw_file = None
        job_id = meta["id"]
        wait_window = (
            effective_wait
            if effective_timeout > effective_wait
            else effective_timeout + 3
        )
        snap = await sup.wait_job_async(job_id, timeout=wait_window)
        if snap is None:
            snap = sup.get_job_detail(job_id, tail_lines=200) or meta
        status = str(snap.get("status", "unknown"))
        pid = snap.get("pid")
        stdout = str(snap.get("stdout", "") or "")
        stderr = str(snap.get("stderr", "") or "")
        if not stdout and not stderr:
            stdout = str(snap.get("output_tail", "") or "")
        elapsed = snap.get("elapsed")
        exit_code = snap.get("exit_code")
        elapsed_text = f"{elapsed:.2f}s" if isinstance(elapsed, (int, float)) else "n/a"
        security.audit_log(
            "remote_exec",
            (
                f"job={job_id} server={srv_name} cwd={target_cwd} "
                f"cmd={command[:160]!r} status={status} exit={exit_code}"
            ),
        )
        if status not in process_supervisor.TERMINAL_STATES:
            partial = stdout or stderr or str(snap.get("output_tail", "") or "")
            partial_clean = security.sanitize_output(partial)
            return (
                "RUNNING_IN_BACKGROUND\n"
                f"job_id: {job_id}\n"
                f"server: {srv_name}\n"
                f"cwd: {target_cwd}\n"
                f"status: {status}\n"
                f"pid: {pid}\n"
                f"Poll with get_job_output('{job_id}') or stop with stop_job('{job_id}').\n"
                "--- partial output ---\n"
                f"{partial_clean}"
            )
        clean_err = _clean_ssh_stderr(stderr)
        if status == "timed_out":
            sections = [
                f"TIMED_OUT (hard timeout {effective_timeout}s reached)",
                f"job_id: {job_id}",
                f"server: {srv_name}",
                f"cwd: {target_cwd}",
                f"elapsed: {elapsed_text}",
                "--- stdout ---",
                stdout.strip(),
            ]
            if clean_err:
                sections.extend(["--- stderr ---", clean_err])
            return security.sanitize_output("\n".join(sections))
        sections = [
            f"server: {srv_name}",
            f"cwd: {target_cwd}",
            f"exit_code: {exit_code}",
            f"elapsed: {elapsed_text}",
            "--- stdout ---",
            stdout.strip(),
        ]
        if clean_err:
            sections.extend(["--- stderr ---", clean_err])
        return security.sanitize_output("\n".join(sections))

    @mcp.tool(annotations=RW, structured_output=False)
    def remote_transfer(
        direction: str,
        remote_path: str,
        local_path: str,
        recursive: bool = False,
        timeout: int = 120,
        server: str = "",
    ) -> str:
        """Transfer files or directories to or from a remote SSH dev server using scp."""
        dir_text = str(direction or "").strip().lower()
        if dir_text not in ("pull", "push"):
            return "ERROR: direction must be 'pull' or 'push'."
        remote_text = str(remote_path or "").strip()
        local_text = str(local_path or "").strip()
        if not remote_text:
            return "ERROR: remote_path must not be empty."
        if not local_text:
            return "ERROR: local_path must not be empty."
        cfg = config.load()
        try:
            srv_name, srv = _resolve_server(server, cfg)
        except ValueError as exc:
            return f"ERROR: {exc}"
        resolved_local = os.path.abspath(os.path.expanduser(local_text))
        allowed, reason = security.check_path_access(
            resolved_local, tool_name="remote_transfer", config_data=cfg
        )
        if not allowed:
            return reason if reason.startswith("ERROR:") else f"ERROR: {reason}"
        if dir_text == "push":
            if not os.path.exists(resolved_local):
                return f"ERROR: local path not found: {resolved_local}"
            if os.path.isdir(resolved_local) and not recursive:
                return (
                    "ERROR: local path is a directory; set recursive=true to push it: "
                    f"{resolved_local}"
                )
        else:
            parent = os.path.dirname(resolved_local) or "."
            try:
                os.makedirs(parent, exist_ok=True)
            except OSError as exc:
                return f"ERROR: failed to create local parent directory: {exc}"
        resolved_remote = remote_text
        if not (resolved_remote.startswith("/") or resolved_remote.startswith("~")):
            default_cwd = str(srv.get("default_cwd", "~") or "~")
            resolved_remote = default_cwd.rstrip("/") + "/" + resolved_remote
        host = str(srv.get("host", "") or "").strip()
        user = str(srv.get("user", "") or "").strip()
        try:
            effective_timeout = max(5, min(int(timeout), 600))
        except (TypeError, ValueError):
            effective_timeout = 120
        target = f"{user}@{host}" if user else host
        remote_spec = f"{target}:{resolved_remote}"
        password = config.get_ssh_password(srv_name)
        try:
            argv, pw_file = _build_scp_argv(
                srv,
                srv_name,
                dir_text,
                remote_spec,
                resolved_local,
                bool(recursive),
                password=password,
            )
        except RuntimeError as exc:
            return f"ERROR: {exc}"
        creationflags = (
            getattr(subprocess, "CREATE_NO_WINDOW", 0) if pos.IS_WINDOWS else 0
        )
        try:
            try:
                proc = subprocess.run(
                    argv,
                    capture_output=True,
                    timeout=effective_timeout,
                    env=_build_ssh_env(),
                    creationflags=creationflags,
                )
            except subprocess.TimeoutExpired:
                security.audit_log(
                    "remote_transfer",
                    (
                        f"server={srv_name} direction={dir_text} remote={resolved_remote} "
                        f"local={resolved_local} status=timed_out"
                    ),
                )
                return (
                    f"ERROR: scp {dir_text} timed out after {effective_timeout}s "
                    f"(server={srv_name})."
                )
            except OSError as exc:
                security.audit_log(
                    "remote_transfer",
                    (
                        f"server={srv_name} direction={dir_text} remote={resolved_remote} "
                        f"local={resolved_local} status=oserror"
                    ),
                )
                return f"ERROR: failed to execute scp: {exc}"
        finally:
            _unlink_silent(pw_file)
        stdout = (proc.stdout or b"").decode("utf-8", errors="replace").strip()
        stderr = _clean_ssh_stderr(
            (proc.stderr or b"").decode("utf-8", errors="replace")
        )
        security.audit_log(
            "remote_transfer",
            (
                f"server={srv_name} direction={dir_text} remote={resolved_remote} "
                f"local={resolved_local} recursive={bool(recursive)} "
                f"exit={proc.returncode}"
            ),
        )
        if proc.returncode == 0:
            sections = [
                f"OK: {dir_text} completed",
                f"server: {srv_name}",
                f"direction: {dir_text}",
                f"remote_path: {resolved_remote}",
                f"local_path: {resolved_local}",
                f"recursive: {bool(recursive)}",
            ]
            if stderr:
                sections.extend(["--- stderr ---", stderr])
            return security.sanitize_output("\n".join(sections))
        sections = [
            f"ERROR: scp {dir_text} failed (exit={proc.returncode})",
            f"server: {srv_name}",
            f"direction: {dir_text}",
            f"remote_path: {resolved_remote}",
            f"local_path: {resolved_local}",
            f"recursive: {bool(recursive)}",
        ]
        if stderr:
            sections.extend(["--- stderr ---", stderr])
        if stdout:
            sections.extend(["--- stdout ---", stdout])
        return security.sanitize_output("\n".join(sections))
