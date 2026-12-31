"""CodeBuddy CLI integration MCP tools: codebuddy_run."""

from __future__ import annotations

import os
import re
import shutil
import sys
from pathlib import Path

from mcp.types import ToolAnnotations

import config
import platform_os as pos
import process_supervisor
import security

RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
RW = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)

BASE_DIR = Path(__file__).resolve().parent.parent
SSH_HELPER_CLI = BASE_DIR / "dev_ssh_cli.py"

_PROXY_VARS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)
_PROXY_DROP_VARS = tuple(v for v in _PROXY_VARS if v not in ("NO_PROXY", "no_proxy"))

_GATEWAY_502_RE = re.compile(
    r"(?im)^\s*502\b.*(EACCES|tencentbuddy|proxy|gateway|bad gateway)"
)


def _clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


def _resolve_codebuddy_command(
    executable_override: str,
    model: str,
    continue_session: bool,
) -> list[str]:
    """Resolve the CodeBuddy CLI entry point into a direct, shell-free argv list."""
    override = (executable_override or "").strip()
    resolved: str | None = None

    if override:
        candidate = Path(os.path.expanduser(override))
        if candidate.is_file():
            resolved = str(candidate)
        else:
            resolved = shutil.which(override)
        if not resolved:
            raise FileNotFoundError(f"CodeBuddy executable not found: {override}")
    elif pos.IS_WINDOWS:
        resolved = shutil.which("codebuddy.cmd") or shutil.which("codebuddy")
        if not resolved:
            appdata = os.environ.get("APPDATA", "")
            if appdata:
                npm_cmd = Path(appdata) / "npm" / "codebuddy.cmd"
                if npm_cmd.is_file():
                    resolved = str(npm_cmd)
        if not resolved:
            raise FileNotFoundError(
                "CodeBuddy CLI not found. Install @tencent-ai/codebuddy-code or set "
                "dev_tools.codebuddy.executable in config."
            )
    else:
        resolved = shutil.which("codebuddy")
        if not resolved:
            raise FileNotFoundError(
                "CodeBuddy CLI not found. Install codebuddy or set "
                "dev_tools.codebuddy.executable in config."
            )

    base_argv: list[str]
    resolved_path = Path(resolved)
    if resolved_path.suffix.lower() == ".cmd":
        parent_dir = resolved_path.parent
        js_entry = parent_dir / "node_modules" / "@tencent-ai" / "codebuddy-code" / "bin" / "codebuddy"
        if js_entry.is_file():
            local_node = parent_dir / "node.exe"
            node_exe = str(local_node) if local_node.is_file() else shutil.which("node")
            if node_exe:
                base_argv = [node_exe, str(js_entry)]
            else:
                base_argv = [str(resolved_path)]
        else:
            base_argv = [str(resolved_path)]
    else:
        base_argv = [str(resolved_path)]

    args = (["-c"] if continue_session else []) + ["-p", "-y", "--model", model]
    return base_argv + args


def _build_codebuddy_env(bypass_proxy: bool) -> dict[str, str]:
    """Build a clean subprocess environment for the CodeBuddy CLI."""
    env = pos.filter_subprocess_env()

    for key in ("HOMEDRIVE", "HOMEPATH", "SSH_AUTH_SOCK"):
        if key in os.environ:
            env[key] = os.environ[key]

    env["NODE_NO_WARNINGS"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"

    if not bypass_proxy:
        for key in _PROXY_VARS:
            if key in os.environ:
                env[key] = os.environ[key]
    else:
        for key in _PROXY_DROP_VARS:
            env.pop(key, None)
        for key in ("NO_PROXY", "no_proxy"):
            if key in os.environ:
                env[key] = os.environ[key]

    return env


def _build_ssh_context_prefix(cfg: dict) -> str:
    """Build a compact, non-secret SSH runtime hint for the CodeBuddy CLI prompt."""
    default_srv, servers = config.get_allowed_ssh_servers(cfg)
    if not servers:
        return ""
    entries: list[str] = []
    for name in sorted(str(key) for key in servers.keys()):
        entry = servers.get(name)
        default_cwd = "~"
        if isinstance(entry, dict):
            default_cwd = str(entry.get("default_cwd", "~") or "~").strip() or "~"
        marker = " [default]" if name == default_srv else ""
        entries.append(f"{name} (default_cwd={default_cwd}){marker}")
    helper_cmd = (
        f'"{sys.executable}" "{SSH_HELPER_CLI}" '
        "<servers|list|search|read|edit|write|exec|pull|push>"
    )
    lines = [
        "SSH runtime hint: Allowed SSH Servers: " + "; ".join(entries) + ".",
        "For SSH servers use this exact local helper command "
        "(no shell quoting or password issues): " + helper_cmd
        + " -- inspect, read, edit, write, or run commands on those servers.",
        "Reminder: keep all code comments and docstrings in English only.",
    ]
    return "\n".join(lines)


def _clean_stderr(stderr: str) -> str:
    """Remove noisy Node.js experimental warning lines from stderr."""
    lines = stderr.splitlines()
    kept = [
        line
        for line in lines
        if "UNDICI-EHPA" not in line and "--trace-warnings" not in line
    ]
    return "\n".join(kept).strip()


def _has_gateway_502(stdout: str, stderr: str) -> bool:
    return bool(_GATEWAY_502_RE.search(stdout or "") or _GATEWAY_502_RE.search(stderr or ""))


def register(mcp) -> None:
    @mcp.tool(annotations=RW, structured_output=False)
    async def codebuddy_run(
        prompt: str,
        cwd: str = "",
        model: str = "",
        continue_session: bool = False,
        wait_seconds: int = 0,
        timeout: int = 0,
        bypass_proxy: bool | None = None,
    ) -> str:
        """        Run the CodeBuddy coding CLI on a focused task and return its output.

        When CodeBuddy is available on this host, web Gemini MUST delegate ALL
        heavy code/script understanding, analysis, writing, and modification —
        both local files and files on Allowed SSH Servers — to this tool.
        Web Gemini acts strictly as Orchestrator & Auditor, not as the code
        editor. Use `continue_session=True` for multi-turn review/fix loops so
        follow-up prompts reuse the previous CodeBuddy session, and audit
        results with independent read/verify tools instead of editing code by
        hand. Write a clear, specific prompt describing the goal and the exact
        files involved. Keep each task focused on 1-3 files to avoid upstream
        gateway failures (502) caused by oversized contexts; split larger jobs
        into smaller runs. Set wait_seconds to wait longer for completion; if
        the run exceeds the wait window it continues in the background and
        returns a job_id usable with get_job_output(job_id) and
        stop_job(job_id).
        """
        if not isinstance(prompt, str) or not prompt.strip():
            return "ERROR: prompt is required."

        cfg = config.load()
        cb_cfg = (cfg.get("dev_tools") or {}).get("codebuddy") or {}

        raw_cwd = (
            (cwd or "").strip()
            or str(cb_cfg.get("default_cwd", "") or "").strip()
            or os.path.expanduser("~")
        )
        resolved_cwd = os.path.abspath(os.path.expanduser(raw_cwd))
        if not os.path.isdir(resolved_cwd):
            return f"ERROR: directory not found: {resolved_cwd}"
        allowed, reason = security.check_path_access(
            resolved_cwd, tool_name="codebuddy_run", config_data=cfg
        )
        if not allowed:
            return reason if reason.startswith("ERROR:") else f"ERROR: {reason}"

        resolved_model = (
            (model or "").strip()
            or str(cb_cfg.get("default_model", "") or "").strip()
            or "deepseek-v4.1-flash"
        )

        if wait_seconds > 0:
            effective_wait = _clamp(int(wait_seconds), 5, 110)
        else:
            effective_wait = _clamp(
                int(cb_cfg.get("default_wait_seconds", 50) or 50), 5, 110
            )

        if timeout > 0:
            effective_timeout = _clamp(int(timeout), 15, 900)
        else:
            effective_timeout = _clamp(
                int(cb_cfg.get("default_timeout", 300) or 300), 15, 900
            )

        effective_bypass_proxy = (
            bool(cb_cfg.get("bypass_proxy", False))
            if bypass_proxy is None
            else bool(bypass_proxy)
        )

        try:
            argv = _resolve_codebuddy_command(
                str(cb_cfg.get("executable", "") or ""),
                resolved_model,
                continue_session,
            )
        except FileNotFoundError as exc:
            return f"ERROR: {exc}"

        effective_prompt = prompt
        ssh_prefix = _build_ssh_context_prefix(cfg)
        if ssh_prefix:
            effective_prompt = f"{ssh_prefix}\n\n{prompt}"

        proc_env = _build_codebuddy_env(effective_bypass_proxy)
        display_cmd = (
            f"codebuddy {'-c ' if continue_session else ''}-p -y --model {resolved_model}"
        )

        sup = process_supervisor.get_supervisor()
        try:
            meta = sup.start_job(
                display_cmd,
                argv=argv,
                stdin_data=effective_prompt.encode("utf-8"),
                cwd=resolved_cwd,
                label=f"codebuddy:{resolved_model}",
                hard_timeout=effective_timeout,
                check_security=False,
                env=proc_env,
            )
        except Exception as exc:
            return f"ERROR: failed to start codebuddy: {exc}"

        job_id = meta["id"]
        wait_window = effective_wait if effective_timeout > effective_wait else effective_timeout + 3
        snap = await sup.wait_job_async(job_id, timeout=wait_window)
        if snap is None:
            detail = sup.get_job_detail(job_id, tail_lines=200) or meta
            snap = detail

        status = str(snap.get("status", "unknown"))
        pid = snap.get("pid")
        stdout = str(snap.get("stdout", "") or "")
        stderr = str(snap.get("stderr", "") or "")
        if not stdout and not stderr:
            fallback_out = str(snap.get("output_tail", "") or "")
            stdout = fallback_out
        elapsed = snap.get("elapsed")
        exit_code = snap.get("exit_code")

        security.audit_log(
            "codebuddy_run",
            (
                f"job={job_id} model={resolved_model} cwd={resolved_cwd} "
                f"continue={continue_session} status={status} exit={exit_code}"
            ),
        )

        if status not in process_supervisor.TERMINAL_STATES:
            partial = stdout or stderr or str(snap.get("output_tail", "") or "")
            partial_clean = security.sanitize_output(partial)
            return (
                "RUNNING_IN_BACKGROUND\n"
                f"job_id: {job_id}\n"
                f"model: {resolved_model}\n"
                f"cwd: {resolved_cwd}\n"
                f"status: {status}\n"
                f"pid: {pid}\n"
                f"Poll with get_job_output('{job_id}') or stop with stop_job('{job_id}').\n"
                "--- partial output ---\n"
                f"{partial_clean}"
            )

        clean_err = _clean_stderr(stderr)

        if _has_gateway_502(stdout, stderr):
            return security.sanitize_output(
                "ERROR: CodeBuddy CLI upstream gateway failure (502). "
                "The request context was likely too large or the upstream endpoint was temporarily "
                "unavailable. Narrow the scope to 1-3 files per run, or retry later.\n"
                f"job_id: {job_id}  model: {resolved_model}  cwd: {resolved_cwd}  "
                f"exit_code: {exit_code}"
            )

        elapsed_text = f"{elapsed:.2f}s" if isinstance(elapsed, (int, float)) else "n/a"

        if status == "timed_out":
            timeout_sections = [
                f"TIMED_OUT (hard timeout {effective_timeout}s reached)",
                f"job_id: {job_id}",
                f"model: {resolved_model}",
                f"cwd: {resolved_cwd}",
                f"elapsed: {elapsed_text}",
                "--- stdout ---",
                stdout.strip(),
            ]
            if clean_err:
                timeout_sections.extend(["--- stderr ---", clean_err])
            return security.sanitize_output("\n".join(timeout_sections))

        sections = [
            f"exit_code: {exit_code}",
            f"model: {resolved_model}",
            f"cwd: {resolved_cwd}",
            f"continue_session: {continue_session}",
            f"elapsed: {elapsed_text}",
            "--- stdout ---",
            stdout.strip(),
        ]
        if clean_err:
            sections.extend(["--- stderr ---", clean_err])
        return security.sanitize_output("\n".join(sections))
