#!/usr/bin/env python3
"""Command-line interface for remote dev server operations."""

import argparse
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

# Make the repository root importable when run as a standalone script.
sys.path.insert(0, str(Path(__file__).resolve().parent))

import config
import platform_os as pos
import security
from tools import dev_server


def _reconfigure_streams():
    """Force UTF-8 on standard streams."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except Exception:
            pass


def _sanitize(text):
    """Convert to text and remove sensitive values."""
    return str(security.sanitize_output("" if text is None else str(text)))


def _emit(text, stream=None):
    """Print sanitized text."""
    print(_sanitize(text), file=stream or sys.stdout)


def _field(obj, key, default=None):
    """Read a field from either a mapping or an object."""
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _text(result):
    """Convert an arbitrary remote result into printable text."""
    if result is None:
        return ""
    if isinstance(result, bytes):
        return result.decode("utf-8", "replace")
    if isinstance(result, str):
        return result
    return json.dumps(result, ensure_ascii=False, indent=2)


def _resolve(name):
    """Resolve a server and return it with its effective name."""
    srv_name, srv = dev_server._resolve_server(name or "")
    return srv, srv_name


def _run(srv, code, payload, name, timeout=30):
    """Execute remote Python code through dev_server."""
    return dev_server._run_remote_python(srv, code, payload, timeout=timeout, srv_name=name)


def _check_result(result):
    """Raise when a remote operation did not succeed."""
    if not result.get("ok"):
        raise RuntimeError(result.get("error", "remote operation failed"))
    return result


def _default_cwd(srv):
    """Return the server's default working directory."""
    return srv.get("default_cwd", "~") or "~"


def _resolve_remote_path(srv, remote):
    """Resolve a remote path relative to the server's default directory."""
    remote = remote or ""
    if remote.startswith("/") or remote.startswith("~"):
        return remote
    base = _default_cwd(srv)
    if not remote:
        return base
    return base.rstrip("/") + "/" + remote.lstrip("/")


def _target_host(srv):
    """Build the SSH host target specifier."""
    user = srv.get("user", "")
    host = srv.get("host", "")
    return f"{user}@{host}" if user else host


def _creation_flags():
    """Return platform-specific subprocess creation flags."""
    return getattr(subprocess, "CREATE_NO_WINDOW", 0) if pos.IS_WINDOWS else 0


def _decode(data):
    """Decode subprocess output bytes safely."""
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return str(data)


def cmd_servers(args):
    """List allowed servers without exposing passwords."""
    default_name, servers = config.get_allowed_ssh_servers()
    if not servers:
        _emit("(none)")
        return
    for name, srv in servers.items():
        user = _field(srv, "user", "")
        host = _field(srv, "host", "")
        port = _field(srv, "port", "")
        cwd = _field(srv, "default_cwd", "")
        marker = " [default]" if name == default_name else ""
        _emit(f"{name}{marker}: user={user} host={host} port={port} default_cwd={cwd}")


def cmd_list(args):
    """List a remote directory."""
    srv, name = _resolve(args.server)
    payload = {
        "path": args.path,
        "default_cwd": _default_cwd(srv),
        "max_entries": args.max_entries,
        "max_results": args.max_entries,
        "show_hidden": args.show_hidden,
        "include_hidden": args.show_hidden,
    }
    result = _check_result(_run(srv, dev_server._REMOTE_LIST_DIR_CODE, payload, name))
    directory = result.get("path", args.path or _default_cwd(srv))
    entries = result.get("entries", []) or []
    _emit(f"Server: {name}")
    _emit(f"Directory: {directory}")
    _emit(f"Entries: {len(entries)}")
    for entry in entries:
        entry_name = _field(entry, "name", "")
        if _field(entry, "is_dir", False):
            _emit(f"[DIR] {entry_name}")
        else:
            size = int(_field(entry, "size", 0) or 0)
            _emit(f"{size:>10}  {entry_name}")


def cmd_read(args):
    """Read a remote file and print numbered lines."""
    srv, name = _resolve(args.server)
    payload = {
        "path": args.path,
        "default_cwd": _default_cwd(srv),
        "start_line": args.start_line,
        "end_line": args.end_line,
        "max_lines": args.max_lines,
    }
    result = _check_result(_run(srv, dev_server._REMOTE_READ_FILE_CODE, payload, name))
    start = int(result.get("start", 1))
    lines = result.get("lines", []) or []
    path = result.get("path", args.path)
    total = result.get("total_lines", len(lines))
    _emit(f"File: {path} (lines {start}-{start + len(lines) - 1 if lines else start} of {total})")
    for number, line in enumerate(lines, start):
        _emit(f"{number:>6}: {line}")


def _read_local(path):
    """Read a local UTF-8 text file."""
    return Path(path).read_text(encoding="utf-8")


def cmd_write(args):
    """Write content to a remote file."""
    if args.content is not None:
        content = args.content
    elif args.content_file:
        content = _read_local(args.content_file)
    else:
        content = sys.stdin.read()
    size = len(content.encode("utf-8"))
    limit = int((config.load().get("server") or {}).get("max_write_bytes", 10485760) or 10485760)
    if size > limit:
        raise ValueError(f"content is {size} bytes; limit is {limit}")
    srv, name = _resolve(args.server)
    security.audit_log("dev_ssh_cli:write", f"server={name} path={args.path} bytes={size}")
    payload = {
        "path": args.path,
        "default_cwd": _default_cwd(srv),
        "content": content,
        "max_bytes": limit,
        "create_dirs": not args.no_create_dirs,
        "overwrite": not args.no_overwrite,
    }
    result = _check_result(_run(srv, dev_server._REMOTE_WRITE_FILE_CODE, payload, name))
    path = result.get("path", args.path)
    nbytes = result.get("bytes", size)
    _emit(f"OK: wrote {nbytes} bytes to {path}")


def cmd_edit(args):
    """Replace text in a remote file and print the diff."""
    old = args.old if args.old is not None else _read_local(args.old_file)
    new = args.new if args.new is not None else _read_local(args.new_file)
    srv, name = _resolve(args.server)
    security.audit_log("dev_ssh_cli:edit", f"server={name} path={args.path} replace_all={args.replace_all}")
    payload = {
        "path": args.path,
        "default_cwd": _default_cwd(srv),
        "old": old,
        "new": new,
        "old_text": old,
        "new_text": new,
        "replace_all": args.replace_all,
    }
    result = _check_result(_run(srv, dev_server._REMOTE_EDIT_FILE_CODE, payload, name))
    count = result.get("replacements", result.get("count", 0))
    path = result.get("path", args.path)
    _emit(f"OK: replaced {count} occurrence(s) in {path}")
    diff = result.get("diff")
    if diff:
        diff_text = _text(diff)
        preview = diff_text[:2000]
        if len(diff_text) > len(preview):
            preview += "\n... (diff truncated)"
        _emit(preview)


def cmd_search(args):
    """Search remote files for a query."""
    srv, name = _resolve(args.server)
    timeout = max(5, min(args.timeout, 120))
    payload = {
        "path": args.path or "",
        "default_cwd": _default_cwd(srv),
        "query": args.query,
        "glob": args.glob or "",
        "max_results": max(1, min(args.max_results, 500)),
        "case_sensitive": not args.ignore_case,
        "literal": bool(args.literal),
        "filename_only": bool(args.filename_only),
        "timeout": timeout,
    }
    result = _check_result(
        _run(srv, dev_server._REMOTE_SEARCH_CODE, payload, name, timeout=timeout + 5)
    )
    results = result.get("results", []) or []
    _emit(f"Server: {name}")
    _emit(f"Target: {result.get('target', args.path or _default_cwd(srv))}")
    _emit(f"Results: {len(results)}")
    for item in results:
        if isinstance(item, dict):
            path = item.get("path", "")
            line = item.get("line", item.get("line_number", ""))
            text = item.get("text", item.get("line_text", ""))
            _emit(f"{path}:{line}:{text}")
        else:
            _emit(str(item))
    if result.get("truncated"):
        _emit("(truncated)")


def cmd_exec(args):
    """Execute a shell command on a remote server."""
    if args.command is not None:
        cmd = args.command
    else:
        cmd = sys.stdin.read()
    if not cmd.strip():
        raise ValueError("command is empty")
    ok, reason = security.check_command(cmd)
    if not ok:
        raise PermissionError(reason or "command blocked by security policy")
    srv, name = _resolve(args.server)
    base = _default_cwd(srv)
    if args.cwd:
        resolved_cwd = _resolve_remote_path(srv, args.cwd)
    else:
        resolved_cwd = base
    script = (
        f"__GPA_CWD={shlex.quote(resolved_cwd)}\n"
        'case "$__GPA_CWD" in\n'
        '  "~") __GPA_CWD="$HOME" ;;\n'
        '  "~/"*) __GPA_CWD="$HOME/${__GPA_CWD#"~/"}" ;;\n'
        "esac\n"
        'cd -- "$__GPA_CWD" || exit 1\n'
        f"{cmd}\n"
    )
    timeout = max(5, min(args.timeout, 900))
    security.audit_log("dev_ssh_cli:exec", f"server={name} cwd={resolved_cwd}")
    argv, pw_file = dev_server._build_ssh_exec_argv(
        srv, name, ["bash", "-s"], password=config.get_ssh_password(name)
    )
    try:
        proc = subprocess.run(
            argv,
            input=script.encode("utf-8"),
            capture_output=True,
            timeout=timeout,
            env=dev_server._build_ssh_env(),
            creationflags=_creation_flags(),
        )
    finally:
        dev_server._unlink_silent(pw_file)
    out_text = _decode(proc.stdout)
    err_text = dev_server._clean_ssh_stderr(_decode(proc.stderr))
    if out_text:
        _emit(out_text.rstrip("\n"), sys.stdout)
    if err_text:
        _emit(err_text.rstrip("\n"), sys.stderr)
    return proc.returncode


def _transfer(args, direction):
    """Transfer files between local and remote hosts with scp."""
    resolved_local = os.path.abspath(os.path.expanduser(args.local))
    cfg = config.load()
    allowed, reason = security.check_path_access(
        resolved_local, tool_name="remote_transfer", config_data=cfg
    )
    if not allowed:
        raise PermissionError(reason or "local path access denied")
    srv, name = _resolve(args.server)
    resolved_remote = _resolve_remote_path(srv, args.remote)
    remote_spec = f"{_target_host(srv)}:{resolved_remote}"
    timeout = max(5, min(args.timeout, 900))
    security.audit_log(
        f"dev_ssh_cli:{direction}",
        f"server={name} local={resolved_local} remote={resolved_remote}",
    )
    argv, pw_file = dev_server._build_scp_argv(
        srv,
        name,
        direction,
        remote_spec,
        resolved_local,
        bool(args.recursive),
        password=config.get_ssh_password(name),
    )
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            timeout=timeout,
            env=dev_server._build_ssh_env(),
            creationflags=_creation_flags(),
        )
    finally:
        dev_server._unlink_silent(pw_file)
    out_text = _decode(proc.stdout)
    err_text = dev_server._clean_ssh_stderr(_decode(proc.stderr))
    if out_text:
        _emit(out_text.rstrip("\n"), sys.stdout)
    if err_text:
        _emit(err_text.rstrip("\n"), sys.stderr)
    return proc.returncode


def cmd_pull(args):
    """Copy files from the remote server to the local host."""
    return _transfer(args, "pull")


def cmd_push(args):
    """Copy files from the local host to the remote server."""
    return _transfer(args, "push")


def build_parser():
    """Build the command-line parser."""
    parser = argparse.ArgumentParser(description="Remote dev server file CLI")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("servers", help="list allowed servers").set_defaults(func=cmd_servers)

    p = sub.add_parser("list", help="list a remote directory")
    p.add_argument("--server")
    p.add_argument("--path")
    p.add_argument("--max-entries", type=int, default=200)
    p.add_argument("--show-hidden", action="store_true")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("read", help="read a remote file")
    p.add_argument("--path", required=True)
    p.add_argument("--server")
    p.add_argument("--start-line", type=int, default=1)
    p.add_argument("--end-line", type=int, default=0)
    p.add_argument("--max-lines", type=int, default=400)
    p.set_defaults(func=cmd_read)

    p = sub.add_parser("write", help="write a remote file")
    p.add_argument("--path", required=True)
    p.add_argument("--server")
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--content")
    source.add_argument("--content-file")
    source.add_argument("--stdin", action="store_true")
    p.add_argument("--no-create-dirs", action="store_true")
    p.add_argument("--no-overwrite", action="store_true")
    p.set_defaults(func=cmd_write)

    p = sub.add_parser("edit", help="edit a remote file")
    p.add_argument("--path", required=True)
    p.add_argument("--server")
    old = p.add_mutually_exclusive_group(required=True)
    old.add_argument("--old")
    old.add_argument("--old-file")
    new = p.add_mutually_exclusive_group(required=True)
    new.add_argument("--new")
    new.add_argument("--new-file")
    p.add_argument("--replace-all", action="store_true")
    p.set_defaults(func=cmd_edit)

    p = sub.add_parser("search", help="search remote files")
    p.add_argument("--query", required=True)
    p.add_argument("--path")
    p.add_argument("--glob")
    p.add_argument("--max-results", type=int, default=100)
    p.add_argument("-i", "--ignore-case", action="store_true")
    p.add_argument("--literal", action="store_true")
    p.add_argument("--filename-only", action="store_true")
    p.add_argument("--timeout", type=int, default=30)
    p.add_argument("--server")
    p.set_defaults(func=cmd_search)

    p = sub.add_parser("exec", help="execute a remote shell command")
    source = p.add_mutually_exclusive_group()
    source.add_argument("--command")
    source.add_argument("--stdin", action="store_true")
    p.add_argument("--cwd")
    p.add_argument("--timeout", type=int, default=60)
    p.add_argument("--server")
    p.set_defaults(func=cmd_exec)

    p = sub.add_parser("pull", help="copy files from the remote server")
    p.add_argument("--remote", required=True)
    p.add_argument("--local", required=True)
    p.add_argument("--recursive", action="store_true")
    p.add_argument("--timeout", type=int, default=120)
    p.add_argument("--server")
    p.set_defaults(func=cmd_pull)

    p = sub.add_parser("push", help="copy files to the remote server")
    p.add_argument("--local", required=True)
    p.add_argument("--remote", required=True)
    p.add_argument("--recursive", action="store_true")
    p.add_argument("--timeout", type=int, default=120)
    p.add_argument("--server")
    p.set_defaults(func=cmd_push)
    return parser


def main(argv=None):
    """Run the CLI and return the process exit code."""
    _reconfigure_streams()
    args = build_parser().parse_args(argv)
    try:
        rc = args.func(args)
        return rc if isinstance(rc, int) else 0
    except Exception as exc:
        _emit(f"error: {exc}", sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
