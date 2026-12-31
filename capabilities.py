"""Central platform capability registry and multi-node summary for Gemini PC Agent (M4 / INC-005).

Provides one authoritative capability map used identically by:
- MCP tool discovery (`PolicyFastMCP.list_tools`)
- MCP tool dispatch (`PolicyFastMCP.call_tool`)
- Context bootstrap (`tools/context_tools.py`)
- Admin Dashboard APIs (`admin.py`) and `/health`
"""

from __future__ import annotations

import importlib.util
import os
import platform
import shutil
import socket
from pathlib import Path
from typing import Any, Callable

import config as cfg
import platform_os as pos
import tool_registry as tr

TOOL_CAPABILITY_REQUIREMENTS: dict[str, str] = {
    "inspect_ui": "uia",
    "click_element": "uia",
    "take_screenshot": "screenshot",
    "get_screen_info": "has_display",
    "list_windows": "window_management",
    "focus_window": "window_management",
    "close_window": "window_management",
    "wait_for_window": "window_management",
    "resize_move_window": "window_management",
    "set_window_state": "window_management",
    "mouse_move": "mouse_keyboard",
    "mouse_click": "mouse_keyboard",
    "mouse_drag": "mouse_keyboard",
    "mouse_scroll": "mouse_keyboard",
    "type_text": "mouse_keyboard",
    "press_key": "mouse_keyboard",
    "clipboard": "clipboard",
    "clipboard_image": "clipboard",
    "codebuddy_run": "codebuddy",
    "remote_exec": "dev_server",
    "remote_list_dir": "dev_server",
    "remote_read_file": "dev_server",
    "remote_write_file": "dev_server",
    "remote_edit_file": "dev_server",
    "remote_search_code": "dev_server",
    "remote_transfer": "dev_server",
}


def _safe_load_config(config_data: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return provided config data, or load config safely with a fallback to an empty dict."""
    if config_data is not None:
        return config_data
    try:
        loaded = cfg.load()
        return loaded if isinstance(loaded, dict) else {}
    except Exception:
        return {}


def _get_nested_dict(data: dict[str, Any], *keys: str) -> dict[str, Any]:
    """Traverse nested dict keys and return an empty dict when a level is missing or invalid."""
    current: Any = data
    for key in keys:
        if not isinstance(current, dict):
            return {}
        current = current.get(key)
    return current if isinstance(current, dict) else {}


def _probe_codebuddy_available(
    which_fn: Callable[[str], str | None],
    is_windows: bool,
    config_data: dict[str, Any],
) -> bool:
    """Probe whether the CodeBuddy CLI is available without spawning subprocesses or network calls."""
    cb_cfg = _get_nested_dict(config_data, "dev_tools", "codebuddy")
    executable = str(cb_cfg.get("executable", "") or "").strip()
    if executable:
        if Path(os.path.expanduser(executable)).is_file():
            return True
        return bool(which_fn(executable))
    if is_windows:
        if which_fn("codebuddy.cmd") or which_fn("codebuddy"):
            return True
        appdata = os.environ.get("APPDATA", "")
        if appdata:
            npm_cb = Path(appdata) / "npm" / "codebuddy.cmd"
            if npm_cb.is_file():
                return True
        return False
    return bool(which_fn("codebuddy"))


def _probe_dev_server_available(
    which_fn: Callable[[str], str | None],
    config_data: dict[str, Any],
    is_windows: bool = False,
) -> bool:
    """Probe whether an SSH client and at least one allowed SSH server are available."""
    has_client = bool(which_fn("ssh")) or (is_windows and bool(which_fn("plink")))
    if not has_client:
        return False
    _, servers = cfg.get_allowed_ssh_servers(config_data)
    return bool(servers)


def _default_has_module(mod_name: str) -> bool:
    try:
        return importlib.util.find_spec(mod_name) is not None
    except Exception:
        return False


def detect_platform_capabilities(
    *,
    is_windows: bool | None = None,
    is_linux: bool | None = None,
    is_macos: bool | None = None,
    display_env: dict[str, str] | None = None,
    which_fn: Callable[[str], str | None] | None = None,
    has_module_fn: Callable[[str], bool] | None = None,
    autostart_backend: str | None = None,
    config_data: dict[str, Any] | None = None,
    has_codebuddy: bool | None = None,
    has_dev_server: bool | None = None,
) -> dict[str, Any]:
    """Detect active platform & desktop capabilities with optional test overrides."""
    is_win = pos.IS_WINDOWS if is_windows is None else bool(is_windows)
    is_lin = pos.IS_LINUX if is_linux is None else bool(is_linux)
    is_mac = pos.IS_MACOS if is_macos is None else bool(is_macos)
    disp = pos.detect_display_env() if display_env is None else dict(display_env)
    which = shutil.which if which_fn is None else which_fn
    has_mod = _default_has_module if has_module_fn is None else has_module_fn

    if is_win:
        os_family = "windows"
        os_label = "Windows"
    elif is_lin:
        os_family = "linux"
        os_label = "Linux"
    elif is_mac:
        os_family = "macos"
        os_label = "macOS"
    else:
        os_family = "other"
        os_label = platform.system() or "Unknown"

    display_server = str(disp.get("session_type") or ("windows" if is_win else "headless")).lower()
    has_display = True if is_win else (display_server in ("x11", "wayland") or is_mac)

    uia = bool(is_win)

    # Clipboard backend detection
    if is_win:
        clipboard = True
        clipboard_backend = "windows"
    elif is_mac:
        has_pb = bool(which("pbcopy") and which("pbpaste"))
        clipboard = has_pb
        clipboard_backend = "pbcopy" if has_pb else "none"
    else:
        if display_server == "wayland" and which("wl-copy") and which("wl-paste"):
            clipboard = True
            clipboard_backend = "wl-clipboard"
        elif has_display and which("xclip"):
            clipboard = True
            clipboard_backend = "xclip"
        elif has_display and which("xsel"):
            clipboard = True
            clipboard_backend = "xsel"
        else:
            clipboard = False
            clipboard_backend = "none"

    # Screenshot backend detection
    if is_win:
        screenshot = True
        screenshot_backend = "windows_gdi"
    elif not has_display:
        screenshot = False
        screenshot_backend = "none"
    elif display_server == "wayland":
        is_kde = "kde" in str(disp.get("desktop") or "").lower()
        if is_kde and which("spectacle"):
            screenshot = True
            screenshot_backend = "spectacle"
        elif which("grim"):
            screenshot = True
            screenshot_backend = "grim"
        elif which("spectacle"):
            screenshot = True
            screenshot_backend = "spectacle"
        elif bool(disp.get("display")):
            if which("scrot"):
                screenshot = True
                screenshot_backend = "xwayland_scrot"
            elif has_mod("PIL"):
                screenshot = True
                screenshot_backend = "xwayland_pillow"
            elif has_mod("pyautogui"):
                screenshot = True
                screenshot_backend = "xwayland_pyautogui"
            else:
                screenshot = False
                screenshot_backend = "none"
        else:
            screenshot = False
            screenshot_backend = "none"
    elif which("scrot"):
        screenshot = True
        screenshot_backend = "scrot"
    elif has_mod("PIL"):
        screenshot = True
        screenshot_backend = "pillow"
    elif has_mod("pyautogui"):
        screenshot = True
        screenshot_backend = "pyautogui"
    else:
        screenshot = False
        screenshot_backend = "none"

    # Mouse & keyboard injection
    if is_win:
        mouse_keyboard = True
    else:
        mouse_keyboard = bool(display_server == "x11" and has_mod("pyautogui"))

    # Window management
    if is_win:
        window_management = True
        window_backend = "win32"
    elif not has_display:
        window_management = False
        window_backend = "none"
    elif which("wmctrl"):
        window_management = True
        window_backend = "wmctrl"
    elif which("xdotool"):
        window_management = True
        window_backend = "xdotool"
    else:
        window_management = False
        window_backend = "none"

    browser = bool(has_mod("playwright"))

    # Desktop notifications
    if is_win:
        notifications = True
        notification_backend = "windows_toast"
    elif is_mac:
        has_osa = bool(which("osascript"))
        notifications = has_osa
        notification_backend = "osascript" if has_osa else "none"
    else:
        has_ns = bool(which("notify-send"))
        notifications = has_ns
        notification_backend = "notify-send" if has_ns else "none"

    if autostart_backend is not None:
        auto_backend = autostart_backend
    elif is_win:
        auto_backend = "windows_startup"
    else:
        auto_backend = "systemd_user" if which("systemctl") else "xdg_autostart"

    cfg_data = _safe_load_config(config_data)
    cb_ok = (
        bool(has_codebuddy)
        if has_codebuddy is not None
        else _probe_codebuddy_available(which, is_win, cfg_data)
    )
    ds_ok = (
        bool(has_dev_server)
        if has_dev_server is not None
        else _probe_dev_server_available(which, cfg_data, is_win)
    )

    return {
        "os_family": os_family,
        "os_label": os_label,
        "display_server": display_server,
        "has_display": has_display,
        "uia": uia,
        "clipboard": clipboard,
        "clipboard_backend": clipboard_backend,
        "screenshot": screenshot,
        "screenshot_backend": screenshot_backend,
        "mouse_keyboard": mouse_keyboard,
        "window_management": window_management,
        "window_backend": window_backend,
        "browser": browser,
        "notifications": notifications,
        "notification_backend": notification_backend,
        "autostart_backend": auto_backend,
        "codebuddy": cb_ok,
        "dev_server": ds_ok,
    }


def get_platform_capabilities() -> dict[str, Any]:
    """Return active host capabilities."""
    return detect_platform_capabilities()


def is_tool_available(tool_name: str, caps: dict[str, Any] | None = None) -> tuple[bool, str]:
    """Check whether `tool_name` is supported by the active platform capability map."""
    req_cap = TOOL_CAPABILITY_REQUIREMENTS.get(tool_name)
    if not req_cap:
        return True, ""
    cap_map = caps if caps is not None else get_platform_capabilities()
    if cap_map.get(req_cap, False):
        return True, ""
    os_lbl = cap_map.get("os_label", "Unknown")
    disp = cap_map.get("display_server", "unknown")
    return (
        False,
        f"Tool '{tool_name}' is unavailable on this host ({os_lbl} / {disp}: missing capability '{req_cap}').",
    )


def filter_available_builtin_names(caps: dict[str, Any] | None = None) -> list[str]:
    """Return built-in tool names from ToolRegistry supported on the capability profile."""
    cap_map = caps if caps is not None else get_platform_capabilities()
    return [
        spec.name
        for spec in tr.ToolRegistry.list_by_source("builtin")
        if is_tool_available(spec.name, cap_map)[0]
    ]


def unavailable_builtin_tools(caps: dict[str, Any] | None = None) -> dict[str, str]:
    """Return `{tool_name: reason}` for built-in tools unsupported on the capability profile."""
    cap_map = caps if caps is not None else get_platform_capabilities()
    out: dict[str, str] = {}
    for spec in tr.ToolRegistry.list_by_source("builtin"):
        ok, reason = is_tool_available(spec.name, cap_map)
        if not ok:
            out[spec.name] = reason
    return out


def build_node_summary(
    base_dir: Path,
    config_data: dict[str, Any] | None = None,
    *,
    active_jobs: int = 0,
    caps: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build unified node identity + platform + capability summary for `/health` and Dashboard."""
    c = config_data if config_data is not None else cfg.load()
    cap_map = caps if caps is not None else detect_platform_capabilities(config_data=c)
    try:
        autostart_info = pos.autostart_status(base_dir)
    except Exception:
        autostart_info = {"enabled": False, "path": "", "backend": cap_map.get("autostart_backend", "unknown")}

    return {
        "name": cfg.get_node_name(c),
        "hostname": socket.gethostname(),
        "platform": cap_map["os_family"],
        "os_label": cap_map["os_label"],
        "display_server": cap_map["display_server"],
        "version": cfg.get_app_version(),
        "capabilities": cap_map,
        "autostart": autostart_info,
        "active_jobs": int(active_jobs),
    }
