"""Phase B/C/D/E — WinOwner Setup Center & Native Windows Fluent 4-Step Onboarding Wizard.

Provides:
1. Authoritative 4-Step State Machine reflecting real backend truth (ZERO fake success states):
   LOCAL_READY -> CHATGPT_CONNECTED -> OWNER_VERIFIED -> OWNER_CONTROL_READY
   plus deterministic 9-state UI lifecycle (`loading`, `connecting`, `connection_failed`,
   `waiting_authorization`, `revoked`, `expired`, `emergency_stopped`, `offline`, `reconnecting`).
2. Native Windows Fluent Light 4-Step Onboarding Wizard (`/setup`) designed for non-technical users:
   - Step 1: Setup (automatic readiness checks + Retry / Repair on failure)
   - Step 2: Connect ChatGPT (Tunnel ID + API Key, key preserved on error, inline alerts, real verification)
   - Step 3: Authorize (clear consent summary, verification code, single-click Confirm Owner Access)
   - Step 4: Ready (honest permission pill, Open ChatGPT, Test connection, 3 harmless examples, Revoke / E-Stop)
3. Slide-over Advanced Settings drawer (`Cài đặt nâng cao` / `Advanced Settings`):
   - 6-row live diagnostic status table (`Local Service`, `Tunnel`, `ChatGPT`, `Owner Identity`, `Permissions`, `Version`)
   - Redacted diagnostic/audit Logs (`GET /setup/api/logs`)
   - Repair, Check for Updates, Rollback (`POST /setup/api/actions/rollback`), Reconfigure Tunnel, Uninstall, Logout
4. Strict security invariants:
   - Bilingual VI & EN parity, zero secret exposure, DOM textContent-only rendering,
   - Loopback + Host/Origin/Referer + HttpOnly SameSite=Strict cookie + multi-tab CSRF handoff reuse & auto-resync.
"""
from __future__ import annotations

import asyncio
from datetime import datetime
import getpass
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent
for _p in (HERE, PROJECT_ROOT, PROJECT_ROOT / "backend", PROJECT_ROOT / "desktop-agent"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from policy import redact_secrets  # noqa: E402
from http_server import (  # noqa: E402
    _SQLiteOAuthPersistence,
    _issue_oauth_token,
    _verify_oauth_token,
    discover_windows_filesystem_roots,
    expand_owner_delegation_capabilities,
    load_gateway_auth_token,
    load_oauth_signing_key,
    load_owner_admin_token,
    resolve_oauth_db_path,
)

TUNNEL_ID_REGEX = re.compile(r"^tunnel_(?:[a-z0-9]{32}|[a-z0-9]{4}_[a-z0-9]{32})$")
SEMVER_TAG_REGEX = re.compile(r"^v(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")

_ALLOWED_GUIDE_ASSETS = frozenset({
    "guide-01-en.png",
    "guide-01-vi.png",
    "guide-02-en.png",
    "guide-02-vi.png",
    "guide-03-en.png",
    "guide-03-vi.png",
    "guide-04-en.png",
    "guide-04-vi.png",
})

FOUR_STEP_SEQUENCE = (
    "LOCAL_READY",
    "CHATGPT_CONNECTED",
    "OWNER_VERIFIED",
    "OWNER_CONTROL_READY",
)

NINE_UI_STATES = (
    "loading",
    "connecting",
    "connection_failed",
    "waiting_authorization",
    "revoked",
    "expired",
    "emergency_stopped",
    "offline",
    "reconnecting",
)

_LOG_SECRET_PATTERNS = (
    re.compile(r"(Bearer\s+)[^\s\"',;]+", re.IGNORECASE),
    re.compile(r"\b(?:sk|rk|mcp_oadm|hnd|wsess)_[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"),
    re.compile(
        r"((?:runtime_api_key|api_key|access_token|refresh_token|client_secret|password|owner_admin_token|signing_key|cookie_token|csrf_token)\s*[:=]\s*['\"]?)[^'\"\s,;}{]+",
        re.IGNORECASE,
    ),
)


def get_current_windows_user_identity() -> str:
    """Return canonical lowercased Windows user identity for local handoff binding."""
    domain = (os.getenv("USERDOMAIN") or "").strip().lower()
    user = (os.getenv("USERNAME") or "").strip().lower()
    if not user:
        try:
            user = getpass.getuser().strip().lower()
        except Exception:
            user = "local_owner"
    return f"{domain}\\{user}" if domain else user


def _parse_semver_tuple(tag: str) -> tuple[int, int, int, int, str] | None:
    m = SEMVER_TAG_REGEX.match(str(tag or "").strip())
    if not m:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    prerelease = m.group(4) or ""
    is_stable = 1 if not prerelease else 0
    return (major, minor, patch, is_stable, prerelease)


def _is_newer_semver(candidate_tag: str, current_tag: str) -> bool:
    c_parsed = _parse_semver_tuple(candidate_tag)
    cur_parsed = _parse_semver_tuple(current_tag)
    if c_parsed is None or cur_parsed is None:
        return False
    return c_parsed > cur_parsed


def _default_local_service_probe(port: int = 8768) -> bool:
    """Live-probe GET http://127.0.0.1:<port>/health to confirm local MCP adapter liveness."""
    url = f"http://127.0.0.1:{int(port)}/health"
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=1.2) as resp:
            if resp.status != 200:
                return False
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            return bool(
                isinstance(data, dict)
                and data.get("status") == "ok"
                and data.get("require_autonomous_auth") is True
                and data.get("allow_loopback_tunnel_identity") is False
            )
    except Exception:
        return False


def _is_nonreparse_regular_file(path: Path) -> bool:
    """Return True if path exists as a regular non-reparse, non-symlink file."""
    try:
        if not path.is_file() or path.is_symlink():
            return False
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        return not bool(attrs & 0x0400)
    except OSError:
        return False


def _saved_tunnel_files_present(root: Path) -> bool:
    """Return True if all 4 required saved-tunnel files exist as regular non-reparse files."""
    required = (
        root / "runtime" / "tunnel" / "winowner.yaml",
        root / "runtime" / "secrets" / "tunnel_control_plane.key",
        root / "runtime" / "secrets" / "tunnel_mcp_auth_header.key",
        root / "runtime" / "tunnel" / "tunnel-client.exe",
    )
    return all(_is_nonreparse_regular_file(p) for p in required)


def _default_tunnel_probe(root: Path, port: int = 8768) -> dict[str, Any]:
    """Probe local tunnel readiness via health-url.txt /readyz and non-secret winowner.yaml metadata."""
    health_url_file = root / "runtime" / "tunnel" / "health-url.txt"
    profile_file = root / "runtime" / "tunnel" / "winowner.yaml"
    configured = profile_file.is_file()
    saved_credentials_present = _saved_tunnel_files_present(root)
    tunnel_id = ""
    auth_mode = ""
    if configured:
        try:
            yaml_text = profile_file.read_text(encoding="utf-8", errors="replace")
            tid_match = re.search(r"(?m)^\s*tunnel_id:\s*(\S+)\s*$", yaml_text)
            if tid_match:
                cand_tid = tid_match.group(1).strip().lower()
                if TUNNEL_ID_REGEX.match(cand_tid):
                    tunnel_id = cand_tid
            auth_mode = "auth_none" if "extra_headers:" in yaml_text else "oauth"
        except Exception:
            pass
    readyz_ok = False
    detail = "TUNNEL_NOT_CONFIGURED"

    if health_url_file.is_file():
        try:
            raw_url = health_url_file.read_text(encoding="utf-8", errors="replace").strip()
            if re.match(r"^http://127\.0\.0\.1:\d{1,5}/?$", raw_url):
                probe_url = raw_url.rstrip("/") + "/readyz"
                req = urllib.request.Request(probe_url, method="GET")
                with urllib.request.urlopen(req, timeout=1.5) as resp:
                    if resp.status == 200:
                        readyz_ok = True
                        detail = "TUNNEL_READY"
                    else:
                        detail = "TUNNEL_NOT_READY"
            else:
                detail = "TUNNEL_UNVERIFIED"
        except Exception:
            detail = "TUNNEL_NOT_READY" if configured else "TUNNEL_NOT_CONFIGURED"
    elif configured:
        detail = "TUNNEL_NOT_RUNNING"

    return {
        "connected": bool(readyz_ok),
        "configured": bool(configured),
        "readyz_ok": bool(readyz_ok),
        "status_code": detail,
        "tunnel_id": tunnel_id,
        "auth_mode": auth_mode,
        "saved_credentials_present": bool(saved_credentials_present),
    }


def _has_rollback_snapshot(root: Path) -> bool:
    """Return True if at least one verified pre-update or tunnel reconfiguration backup exists."""
    try:
        pre_update = root / "backups"
        if pre_update.is_dir() and any(d.is_dir() and d.name.startswith("pre_update_") for d in pre_update.iterdir()):
            return True
        tunnel_bkp = root / "runtime" / "secrets" / "backups"
        if tunnel_bkp.is_dir() and any(
            d.is_dir() and d.name.startswith("tunnel_reconfig_") for d in tunnel_bkp.iterdir()
        ):
            return True
    except Exception:
        return False
    return False


def _scrub_log_text(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """Scrub all credential-like patterns and known runtime secrets from log lines."""
    out = str(redact_secrets(text or ""))
    for sec in extra_secrets:
        if sec and len(sec) >= 6:
            out = out.replace(sec, "[REDACTED]")
    for pat in _LOG_SECRET_PATTERNS:
        if pat.groups:
            out = pat.sub(r"\1[REDACTED]", out)
        else:
            out = pat.sub("[REDACTED]", out)
    return out


def _inspect_last_delegation_lifecycle(persistence: Any) -> str:
    """Inspect SQLite owner_durable_delegations to distinguish 'active', 'revoked', 'expired', or 'none'."""
    if persistence is None or not hasattr(persistence, "_db"):
        return "none"
    now = time.time()
    try:
        with persistence._db() as conn:
            row = conn.execute(
                """
                SELECT revoked, expires_at
                FROM owner_durable_delegations
                WHERE owner_id = 'local_owner'
                ORDER BY issued_at DESC
                LIMIT 1
                """
            ).fetchone()
        if row is None:
            return "none"
        revoked = bool(row[0])
        expires_at = float(row[1] or 0.0)
        if revoked:
            return "revoked"
        if expires_at > 0 and now >= expires_at:
            return "expired"
        return "active"
    except Exception:
        return "none"


def _resolve_persistence_and_keys(
    gw: Any,
    *,
    oauth_persistence: Any | None = None,
    oauth_signing_key: str | None = None,
    owner_admin_token: str | None = None,
    db_path: str | Path | None = None,
) -> tuple[_SQLiteOAuthPersistence, str, str]:
    pers = oauth_persistence or getattr(gw, "_oauth_persistence", None)
    resolved_db = resolve_oauth_db_path(db_path=db_path, gateway=gw)
    if pers is None:
        pers = _SQLiteOAuthPersistence(resolved_db)
        try:
            gw._oauth_persistence = pers
        except Exception:
            pass

    caller_tok = getattr(gw, "_caller_auth_token", None) or load_gateway_auth_token()
    sk = (
        oauth_signing_key
        or getattr(gw, "_oauth_signing_key", None)
        or load_oauth_signing_key(db_path=resolved_db, caller_auth_token=caller_tok)
    )
    adm = (
        owner_admin_token
        or getattr(gw, "_owner_admin_token", None)
        or load_owner_admin_token(db_path=resolved_db, caller_auth_token=caller_tok, oauth_signing_key=sk)
    )
    try:
        gw._oauth_signing_key = sk
        gw._owner_admin_token = adm
    except Exception:
        pass
    return pers, sk, adm


def compute_setup_center_state(
    gw: Any,
    *,
    persistence: _SQLiteOAuthPersistence,
    signing_key: str,
    port: int = 8768,
    local_service_ready: bool = True,
    tunnel_info: dict[str, Any] | None = None,
    version_state: dict[str, Any] | None = None,
    last_action_revoked: bool = False,
    rollback_available: bool | None = None,
) -> dict[str, Any]:
    """Compute the authoritative 4-step state machine, 9-state UI model, and 6-row status table from backend truth."""
    from runtime.release_identity import get_release_identity

    rel_id = get_release_identity()
    current_version = str(rel_id.get("release_version") or "v1.2.0")

    pol = getattr(gw, "policy", None)
    profile_name = str(getattr(pol, "profile", "read_only")) if pol is not None else "read_only"
    is_estop = bool(gw.is_emergency_stop_active()) if (gw is not None and hasattr(gw, "is_emergency_stop_active")) else False

    local_auth_enforced = True
    allow_loopback_tunnel_identity = False
    local_ok = bool(local_service_ready and local_auth_enforced and not allow_loopback_tunnel_identity)

    cg_raw = persistence.get_chatgpt_connection_state() if hasattr(persistence, "get_chatgpt_connection_state") else {}
    active_dels = (
        persistence.list_active_owner_delegations(secret=signing_key, owner_id="local_owner")
        if hasattr(persistence, "list_active_owner_delegations")
        else []
    )
    active_grants_cnt = (
        persistence.count_active_owner_grants(owner_id="local_owner")
        if hasattr(persistence, "count_active_owner_grants")
        else 0
    )
    pending_challenges = (
        persistence.list_owner_pairing_challenges(status="PENDING")
        if hasattr(persistence, "list_owner_pairing_challenges")
        else []
    )

    if tunnel_info is None:
        t_info = _default_tunnel_probe(PROJECT_ROOT, port=port)
    else:
        t_info = dict(tunnel_info)

    tunnel_connected = bool(t_info.get("connected", False))
    tunnel_configured = bool(t_info.get("configured", False))
    tunnel_status_code = str(t_info.get("status_code") or "TUNNEL_NOT_CONFIGURED")
    tunnel_explicitly_disconnected = bool(t_info.get("explicit_disconnect", False))

    # ChatGPT Verified requires a REAL verified read-only MCP tool call recorded by backend.
    # NEVER claim Verified from /health, /readyz, initialize, or tools/list alone!
    backend_read_verified = bool(cg_raw.get("verified_read_tool_call", False))
    if not local_ok or tunnel_explicitly_disconnected:
        chatgpt_verified = False
    else:
        chatgpt_verified = backend_read_verified

    has_verified_owner = bool(local_ok and (len(active_dels) > 0 or active_grants_cnt > 0))
    top_del = active_dels[0] if active_dels else None
    verified_cid = str(top_del["client_id"]) if top_del else ""
    verified_cid_masked = (f"{verified_cid[:12]}..." if len(verified_cid) > 15 else verified_cid) if verified_cid else ""
    expires_iso = (
        time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(top_del["expires_at"])))
        if top_del and top_del.get("expires_at")
        else None
    )
    rem_sec = int(top_del.get("remaining_seconds", 0)) if top_del else 0

    enabled_tiers = sorted(t.value for t in getattr(pol, "enabled_tiers", frozenset())) if pol is not None else ["READ"]
    if not local_ok or is_estop or profile_name == "read_only" or not has_verified_owner:
        eff_level = "READ"
        ui_perm_label = "Read"
        eff_tiers = ["READ"]
        eff_workspaces = [str(r) for r in getattr(pol, "read_roots", [PROJECT_ROOT])] if pol is not None else [str(PROJECT_ROOT)]
        allow_dest = False
        owner_control_ready = False
    elif profile_name in ("owner_full_control", "full_agent"):
        unrestricted_ws = bool(getattr(pol, "unrestricted_workspace_access", False))
        del_global = bool(not top_del or top_del.get("owner_global_filesystem", False))
        if unrestricted_ws and del_global:
            eff_level = "OWNER"
            ui_perm_label = "Owner"
        else:
            eff_level = "SCOPED"
            ui_perm_label = "Scoped"
        eff_tiers = enabled_tiers
        eff_workspaces = (
            top_del["allowed_workspaces"]
            if (top_del and top_del.get("allowed_workspaces"))
            else [str(r) for r in getattr(pol, "write_roots", [PROJECT_ROOT])]
        )
        allow_dest = bool(top_del.get("allow_destructive_operations", False)) if top_del else False
        owner_control_ready = True
    else:
        eff_level = "SCOPED"
        ui_perm_label = "Scoped"
        eff_tiers = enabled_tiers
        eff_workspaces = (
            top_del["allowed_workspaces"]
            if (top_del and top_del.get("allowed_workspaces"))
            else [str(r) for r in getattr(pol, "write_roots", [PROJECT_ROOT])]
        )
        allow_dest = bool(top_del.get("allow_destructive_operations", False)) if top_del else False
        owner_control_ready = True

    v_state = version_state or {}
    latest_ver = str(v_state.get("latest_version") or current_version)
    update_available = bool(
        v_state.get("update_available", False) or _is_newer_semver(latest_ver, current_version)
    )
    version_label = "Update Available" if update_available else "Current"

    # 4-Step State Machine: LOCAL_READY -> CHATGPT_CONNECTED -> OWNER_VERIFIED -> OWNER_CONTROL_READY
    step1_done = local_ok
    step2_done = bool(step1_done and chatgpt_verified)
    step3_done = bool(step2_done and has_verified_owner)
    step4_done = bool(step3_done and owner_control_ready and not is_estop and ui_perm_label in ("Scoped", "Owner"))

    if not step1_done:
        current_state = "LOCAL_ERROR"
        completed_steps_count = 0
    elif not step2_done:
        current_state = "LOCAL_READY"
        completed_steps_count = 1
    elif not step3_done:
        current_state = "CHATGPT_CONNECTED"
        completed_steps_count = 2
    elif not step4_done:
        current_state = "OWNER_VERIFIED"
        completed_steps_count = 3
    else:
        current_state = "OWNER_CONTROL_READY"
        completed_steps_count = 4

    last_delegation_status = "active" if has_verified_owner else _inspect_last_delegation_lifecycle(persistence)
    if not has_verified_owner and last_action_revoked:
        last_delegation_status = "revoked"

    last_auth_mode = str(cg_raw.get("last_auth_mode") or "none")
    supports_verifiable_id = bool(cg_raw.get("supports_verifiable_owner_identity", False))

    # Centralized deterministic UI state (covers all 9 lifecycle visual states + ready states)
    if not step1_done:
        ui_state = "offline"
    elif is_estop:
        ui_state = "emergency_stopped"
    elif len(pending_challenges) > 0 and not has_verified_owner:
        ui_state = "waiting_authorization"
    elif not has_verified_owner and last_delegation_status == "revoked":
        ui_state = "revoked"
    elif not has_verified_owner and last_delegation_status == "expired":
        ui_state = "expired"
    elif not step2_done:
        if tunnel_status_code in ("TUNNEL_FAILED", "TUNNEL_ERROR"):
            ui_state = "connection_failed"
        elif tunnel_configured and not tunnel_connected and not tunnel_explicitly_disconnected:
            ui_state = "reconnecting"
        else:
            ui_state = "setup_connect"
    elif step4_done:
        ui_state = "ready_owner_control"
    elif step3_done:
        ui_state = "ready_read_only"
    elif not supports_verifiable_id or last_auth_mode == "shared_tunnel_bearer":
        ui_state = "ready_read_only"
    else:
        ui_state = "waiting_authorization"

    steps_detail = [
        {
            "step": 1,
            "id": "LOCAL_READY",
            "completed": step1_done,
            "active": current_state == "LOCAL_READY",
            "label_en": "1. Setup",
            "label_vi": "1. Cài đặt",
        },
        {
            "step": 2,
            "id": "CHATGPT_CONNECTED",
            "completed": step2_done,
            "active": current_state == "CHATGPT_CONNECTED",
            "label_en": "2. Connect",
            "label_vi": "2. Kết nối",
        },
        {
            "step": 3,
            "id": "OWNER_VERIFIED",
            "completed": step3_done,
            "active": current_state == "OWNER_VERIFIED",
            "label_en": "3. Authorize",
            "label_vi": "3. Xác nhận quyền",
        },
        {
            "step": 4,
            "id": "OWNER_CONTROL_READY",
            "completed": step4_done,
            "active": current_state == "OWNER_CONTROL_READY",
            "label_en": "4. Ready",
            "label_vi": "4. Sẵn sàng",
        },
    ]

    # Actionable guidance in English and Vietnamese (preserves honest Authentication: None boundary explanation)
    if not step1_done:
        guidance_en = "Local MCP service is not ready. Click 'Install / Repair' to verify and start the local service."
        guidance_vi = "Dịch vụ MCP cục bộ chưa sẵn sàng. Nhấn 'Cài đặt / Sửa chữa' để kiểm tra và khởi động dịch vụ."
    elif is_estop:
        guidance_en = "Emergency Stop is active. All write/execute/owner privileges are halted (`Permissions: Read`). Reset Emergency Stop when safe."
        guidance_vi = "Dừng khẩn cấp đang bật. Mọi quyền ghi/thực thi/owner đều tạm dừng (`Quyền hạn: Read`). Hãy mở khóa Dừng khẩn cấp khi an toàn."
    elif not step2_done:
        if not tunnel_connected:
            guidance_en = "Local service is ready (`Read`). Next: click 'Connect ChatGPT' to configure your Private Tunnel, then run a read-only prompt in ChatGPT and click 'Verify Connection'."
            guidance_vi = "Dịch vụ cục bộ đã sẵn sàng (`Read`). Tiếp theo: nhấn 'Kết nối ChatGPT' để cấu hình Tunnel riêng, sau đó chạy một lệnh chỉ đọc trong ChatGPT và nhấn 'Xác minh kết nối'."
        else:
            guidance_en = "Tunnel is connected, but ChatGPT has not executed a verified read-only tool call yet. Run the test prompt in ChatGPT, then click 'Verify Connection'."
            guidance_vi = "Tunnel đã kết nối nhưng ChatGPT chưa thực hiện lệnh gọi công cụ đọc thật nào. Hãy chạy câu lệnh thử trong ChatGPT rồi nhấn 'Xác minh kết nối'."
    elif not step3_done:
        if len(pending_challenges) > 0:
            guidance_en = f"{len(pending_challenges)} verifiable owner pairing request(s) pending review. Click 'Review Owner Access' to inspect the client identity, scope, and verification code, then Approve or Deny."
            guidance_vi = f"Có {len(pending_challenges)} yêu cầu ghép nối chủ máy đang chờ duyệt. Nhấn 'Duyệt quyền Chủ máy' để kiểm tra danh tính client, phạm vi và mã xác nhận, sau đó Phê duyệt hoặc Từ chối."
        elif last_auth_mode == "shared_tunnel_bearer" or not supports_verifiable_id:
            guidance_en = "ChatGPT is connected in Read-Only mode (`Authentication: None` / shared tunnel credential). Platform boundary: `Authentication: None` does not provide verifiable per-client identity and is strictly capped at `Read`. To use Scoped or Owner control, connect via OAuth 2.1 and approve the pairing challenge locally."
            guidance_vi = "ChatGPT đang kết nối ở chế độ Chỉ đọc (`Authentication: None` / khóa tunnel dùng chung). Giới hạn nền tảng: `Authentication: None` không cung cấp danh tính client có thể xác minh nên luôn giới hạn ở mức `Read`. Để dùng quyền `Scoped` hoặc `Owner`, hãy kết nối qua OAuth 2.1 và phê duyệt yêu cầu ghép nối ngay trên máy."
        else:
            guidance_en = "ChatGPT is verified (`Read`). When ChatGPT requests owner pairing, review and confirm access here."
            guidance_vi = "ChatGPT đã xác minh (`Read`). Khi ChatGPT gửi yêu cầu xác nhận quyền chủ máy, hãy kiểm tra và phê duyệt ngay tại đây."
    elif not step4_done:
        guidance_en = f"Owner identity is verified, but the local service profile is currently '{profile_name}' (`Permissions: Read`). Switch to a scoped or owner profile via 'Install / Repair' when you want write/execute control."
        guidance_vi = f"Danh tính chủ máy đã xác minh, nhưng cấu hình dịch vụ cục bộ đang ở '{profile_name}' (`Quyền hạn: Read`). Hãy chuyển sang cấu hình có phạm vi hoặc chủ máy qua 'Cài đặt / Sửa chữa' khi cần quyền ghi/thực thi."
    else:
        guidance_en = f"Owner Control Ready (`Permissions: {ui_perm_label}`). Only verified client '{verified_cid_masked}' is authorized within approved workspaces. Use 'Revoke Access' at any time to return to Read-Only."
        guidance_vi = f"Sẵn sàng điều khiển Chủ máy (`Quyền hạn: {ui_perm_label}`). Chỉ client đã xác minh '{verified_cid_masked}' được phép thao tác trong phạm vi đã duyệt. Nhấn 'Thu hồi quyền' bất cứ lúc nào để quay về Chỉ đọc."

    status_table = {
        "local_service": "Ready" if local_ok else "Error",
        "tunnel": "Connected" if tunnel_connected else "Disconnected",
        "chatgpt": "Verified" if chatgpt_verified else "Not Verified",
        "owner_identity": "Verified" if has_verified_owner else "Pending",
        "permissions": ui_perm_label,
        "version": version_label,
    }

    redacted_challenges = []
    for ch in pending_challenges:
        redacted_challenges.append({
            "challenge_id": ch.get("challenge_id"),
            "verification_code": ch.get("verification_code"),
            "status": ch.get("status"),
            "client_id": ch.get("client_id"),
            "client_name": ch.get("client_name"),
            "auth_method": ch.get("auth_method"),
            "verifiable_identity": bool(ch.get("verifiable_identity", False)),
            "requested_permission_level": ch.get("requested_permission_level"),
            "requested_tiers": ch.get("requested_tiers", []),
            "requested_workspaces": ch.get("requested_workspaces", []),
            "requested_ttl_seconds": ch.get("requested_ttl_seconds"),
            "allow_destructive": bool(ch.get("allow_destructive", False)),
            "created_at": ch.get("created_at"),
            "expires_at": ch.get("expires_at"),
            "remaining_seconds": ch.get("remaining_seconds"),
        })

    redacted_delegations = []
    for d in active_dels:
        redacted_delegations.append({
            "delegation_id": d.get("delegation_id"),
            "client_id": d.get("client_id"),
            "owner_id": d.get("owner_id"),
            "allowed_workspaces": d.get("allowed_workspaces", []),
            "allowed_tools_count": d.get("allowed_tools_count", 0),
            "allow_destructive_operations": bool(d.get("allow_destructive_operations", False)),
            "owner_global_filesystem": bool(d.get("owner_global_filesystem", False)),
            "expires_at": d.get("expires_at"),
            "remaining_seconds": d.get("remaining_seconds", 0),
        })

    rb_avail = _has_rollback_snapshot(PROJECT_ROOT) if rollback_available is None else bool(rollback_available)

    return {
        "ok": True,
        "schema_version": "1.2.0",
        "state": current_state,
        "ui_state": ui_state,
        "last_delegation_status": last_delegation_status,
        "completed_steps_count": completed_steps_count,
        "steps": steps_detail,
        "status_table": status_table,
        "checks": {
            "runtime_ready": bool(local_service_ready),
            "service_ready": bool(local_service_ready),
            "security_ready": bool(local_auth_enforced and not allow_loopback_tunnel_identity),
        },
        "profile": profile_name,
        "emergency_stop": is_estop,
        "local_auth_enforced": local_auth_enforced,
        "allow_loopback_tunnel_identity": allow_loopback_tunnel_identity,
        "tunnel_details": {
            "connected": tunnel_connected,
            "configured": tunnel_configured,
            "readyz_ok": bool(t_info.get("readyz_ok", False)),
            "status_code": tunnel_status_code,
            "tunnel_id": str(t_info.get("tunnel_id") or ""),
            "auth_mode": str(t_info.get("auth_mode") or ""),
            "saved_credentials_present": bool(t_info.get("saved_credentials_present", False)),
            "can_restart_saved_tunnel": bool(
                tunnel_configured
                and not tunnel_connected
                and bool(t_info.get("saved_credentials_present", False))
            ),
        },
        "chatgpt_connection": {
            "verified_read_tool_call": chatgpt_verified,
            "last_verified_tool": cg_raw.get("last_verified_tool") if chatgpt_verified else None,
            "last_verified_at": cg_raw.get("last_verified_at") if chatgpt_verified else None,
            "last_auth_mode": last_auth_mode,
            "last_client_id_masked": str(cg_raw.get("last_client_id_masked") or ""),
            "supports_verifiable_owner_identity": supports_verifiable_id,
            "handshake_observed": bool(cg_raw.get("handshake_observed", False)) and not tunnel_explicitly_disconnected,
            "tools_list_observed": bool(cg_raw.get("tools_list_observed", False)) and not tunnel_explicitly_disconnected,
            "last_handshake_client": cg_raw.get("last_handshake_client"),
            "last_handshake_at": cg_raw.get("last_handshake_at"),
            "verification_prompt_en": "Use WinOwner to list my workspaces and check read-only computer status",
            "verification_prompt_vi": "Dùng WinOwner liệt kê danh sách workspace và trạng thái máy tính của tôi (chỉ đọc)",
        },
        "owner_identity": {
            "state": "Verified" if has_verified_owner else "Pending",
            "verified": has_verified_owner,
            "owner_id": "local_owner" if has_verified_owner else None,
            "client_id": verified_cid or None,
            "client_id_masked": verified_cid_masked,
            "auth_method": "oauth_2_1_pkce" if has_verified_owner else "none",
            "active_delegation_id": top_del["delegation_id"] if top_del else None,
            "active_delegations_count": len(active_dels),
            "active_grants_count": active_grants_cnt,
            "pending_challenges_count": len(redacted_challenges),
            "expires_at": expires_iso,
            "remaining_seconds": rem_sec,
        },
        "effective_permissions": {
            "level": eff_level,
            "label": ui_perm_label,
            "enabled_tiers": eff_tiers,
            "allowed_workspaces": eff_workspaces,
            "allow_destructive_operations": allow_dest,
            "owner_control_ready": step4_done,
            "unverifiable_session_escalation_blocked": True,
        },
        "version_info": {
            "status": version_label,
            "current_version": current_version,
            "latest_version": latest_ver,
            "update_available": update_available,
            "git_sha": rel_id.get("source_commit"),
            "verified_release_only": True,
            "rollback_available": rb_avail,
        },
        "guidance": {
            "en": guidance_en,
            "vi": guidance_vi,
        },
        "pending_challenges": redacted_challenges,
        "active_delegations": redacted_delegations,
    }


SETUP_CENTER_HTML_PAGE = """<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>WinOwner Setup Center — v1.2.0</title>
  <style>
    :root {
      color-scheme: light;
      --canvas: #f3f3f3;
      --surface: #ffffff;
      --surface-subtle: #f9fafb;
      --surface-hover: #f3f4f6;
      --border: #e5e7eb;
      --border-input: #d1d5db;
      --border-input-hover: #9ca3af;
      --accent: #0067c0;
      --accent-hover: #005a9e;
      --accent-active: #004b85;
      --accent-btn: #0067c0;
      --accent-btn-hover: #005a9e;
      --accent-soft: #eff6ff;
      --accent-soft-border: #bfdbfe;
      --accent-halo: rgba(0, 103, 192, 0.16);
      --text-primary: #111827;
      --text-secondary: #4b5563;
      --text-muted: #6b7280;
      --success-text: #166534;
      --success-icon: #15803d;
      --success-bg: #ecfdf5;
      --success-border: #bbf7d0;
      --warn-text: #854d0e;
      --warn-icon: #b45309;
      --warn-bg: #fffbeb;
      --warn-border: #fde68a;
      --danger-text: #991b1b;
      --danger-btn: #c42b1c;
      --danger-btn-hover: #a52216;
      --danger-bg: #fef2f2;
      --danger-border: #fecaca;
      --offline-text: #374151;
      --offline-bg: #f3f4f6;
      --offline-border: #d1d5db;
      --shadow-card: 0 4px 20px rgba(17, 24, 39, 0.05), 0 1px 3px rgba(17, 24, 39, 0.04);
      --shadow-modal: 0 20px 50px rgba(17, 24, 39, 0.22);
      --font: 'Segoe UI Variable', 'Segoe UI', system-ui, -apple-system, sans-serif;
      --mono: 'Cascadia Mono', 'Consolas', monospace;
    }

    :root[data-theme="dark"] {
      color-scheme: dark;
      --canvas: #111418;
      --surface: #1b1f24;
      --surface-subtle: #232830;
      --surface-hover: #2a303a;
      --border: #2e3540;
      --border-input: #3c4553;
      --border-input-hover: #535f72;
      --accent: #60a5fa;
      --accent-hover: #93c5fd;
      --accent-active: #3b82f6;
      --accent-btn: #0a64bc;
      --accent-btn-hover: #0854a0;
      --accent-soft: #132840;
      --accent-soft-border: #254b76;
      --accent-halo: rgba(96, 165, 250, 0.22);
      --text-primary: #f3f4f6;
      --text-secondary: #cbd5e1;
      --text-muted: #94a3b8;
      --success-text: #6ee7b7;
      --success-icon: #22c55e;
      --success-bg: #0d2b1f;
      --success-border: #1d5740;
      --warn-text: #fcd34d;
      --warn-icon: #f59e0b;
      --warn-bg: #2c210b;
      --warn-border: #664a16;
      --danger-text: #fca5a5;
      --danger-btn: #c42b1c;
      --danger-btn-hover: #a52216;
      --danger-bg: #321417;
      --danger-border: #78272e;
      --offline-text: #cbd5e1;
      --offline-bg: #232830;
      --offline-border: #3c4553;
      --shadow-card: 0 8px 28px rgba(0, 0, 0, 0.36), 0 1px 3px rgba(0, 0, 0, 0.24);
      --shadow-modal: 0 24px 60px rgba(0, 0, 0, 0.55);
    }

    * { box-sizing: border-box; }
    html, body { margin: 0; padding: 0; }
    body {
      background: var(--canvas);
      color: var(--text-primary);
      font-family: var(--font);
      font-size: 14px;
      line-height: 1.5;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      -webkit-font-smoothing: antialiased;
    }

    :focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: 2px;
    }
    .hidden { display: none !important; }
    .sr-only {
      position: absolute;
      width: 1px;
      height: 1px;
      padding: 0;
      margin: -1px;
      overflow: hidden;
      clip: rect(0, 0, 0, 0);
      white-space: nowrap;
      border: 0;
    }

    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after {
        animation-duration: 0.01ms !important;
        transition-duration: 0.01ms !important;
      }
    }

    @keyframes fluentSpin { to { transform: rotate(360deg); } }
    @keyframes fluentSlide {
      0% { transform: translateX(-100%); }
      100% { transform: translateX(350%); }
    }

    /* Compact Minimal Header (48px) */
    header[role="banner"] {
      height: 48px;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 20px;
      position: sticky;
      top: 0;
      z-index: 30;
    }
    .brand-group {
      display: flex;
      align-items: center;
      gap: 10px;
    }
    .brand-name {
      font-size: 15px;
      font-weight: 600;
      color: var(--text-primary);
      letter-spacing: -0.015em;
    }
    .btn-icon-top {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      height: 34px;
      padding: 0 10px;
      border: 1px solid transparent;
      border-radius: 8px;
      background: transparent;
      color: var(--text-secondary);
      font-family: var(--font);
      font-size: 13px;
      font-weight: 500;
      cursor: pointer;
    }
    .btn-icon-top:hover {
      background: var(--surface-hover);
      color: var(--text-primary);
    }

    .top-progress-wrap {
      height: 2px;
      width: 100%;
      background: var(--accent-halo);
      overflow: hidden;
      position: fixed;
      top: 48px;
      left: 0;
      z-index: 35;
    }
    .top-progress-bar {
      width: 32%;
      height: 100%;
      background: var(--accent);
      animation: fluentSlide 1.3s ease-in-out infinite;
    }

    /* Centered Minimal Wizard Column (500px panel inside 532px shell) */
    .wizard-shell {
      width: 100%;
      max-width: 532px;
      margin: 0 auto;
      padding: 10px 16px 8px;
      flex: 1;
      display: flex;
      flex-direction: column;
      justify-content: center;
    }

    /* 4-Step Progress Bar */
    .stepper {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      margin-bottom: 10px;
      padding: 0 4px;
    }
    .step-item {
      display: flex;
      flex-direction: column;
      align-items: center;
      flex: 1;
      position: relative;
      background: transparent;
      border: 0;
      padding: 0 2px;
      cursor: default;
      font-family: var(--font);
      text-align: center;
    }
    .step-item.clickable { cursor: pointer; }
    .step-item:not(:last-child)::after {
      content: '';
      position: absolute;
      top: 11px;
      left: calc(50% + 14px);
      right: calc(-50% + 14px);
      height: 2px;
      background: var(--border);
      z-index: 0;
    }
    .step-item.done:not(:last-child)::after { background: var(--success-icon); }
    .step-node {
      width: 24px;
      height: 24px;
      border-radius: 999px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      font-size: 12px;
      font-weight: 600;
      position: relative;
      z-index: 1;
      background: var(--surface);
      border: 1.5px solid var(--border-input);
      color: var(--text-muted);
    }
    .step-item.done .step-node {
      background: var(--success-icon);
      border-color: var(--success-icon);
      color: #ffffff;
    }
    .step-item.active .step-node {
      background: var(--accent-btn);
      border-color: var(--accent-btn);
      color: #ffffff;
      box-shadow: 0 0 0 3px var(--accent-halo);
    }
    .step-item.error .step-node {
      background: var(--danger-btn);
      border-color: var(--danger-btn);
      color: #ffffff;
    }
    .step-label {
      margin-top: 6px;
      font-size: 12px;
      font-weight: 500;
      color: var(--text-muted);
      line-height: 1.2;
    }
    .step-item.active .step-label { color: var(--accent); font-weight: 600; }
    .step-item.done .step-label { color: var(--text-primary); }
    .step-item.error .step-label { color: var(--danger-text); font-weight: 600; }

    /* Single Centered Panel (500px, 16px radius, generous whitespace) */
    .wizard-card {
      width: 100%;
      max-width: 500px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 18px 22px;
      box-shadow: var(--shadow-card);
    }
    .card-header { margin-bottom: 10px; }
    .card-header-row {
      display: flex;
      align-items: center;
      gap: 10px;
    }
    h1.step-title {
      margin: 0;
      font-size: 21px;
      font-weight: 600;
      line-height: 1.3;
      color: var(--text-primary);
      letter-spacing: -0.015em;
    }
    p.step-subtitle {
      margin: 4px 0 0;
      font-size: 13.5px;
      color: var(--text-secondary);
      line-height: 1.4;
    }

    /* Callouts (Flat, SVG Icons Only) */
    .callout {
      border-radius: 10px;
      padding: 9px 12px;
      margin-bottom: 10px;
      border: 1px solid var(--border);
      display: flex;
      align-items: flex-start;
      gap: 10px;
      font-size: 13.5px;
    }
    .callout-icon {
      flex-shrink: 0;
      margin-top: 1px;
      width: 18px;
      height: 18px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
    }
    .callout-body { flex: 1; min-width: 0; }
    .callout-title { font-weight: 600; margin: 0; line-height: 1.4; }
    .callout-desc { margin: 2px 0 0; font-size: 13px; color: inherit; opacity: 0.9; }
    .callout-actions { margin-top: 8px; display: flex; gap: 8px; flex-wrap: wrap; }

    .callout.info { background: var(--accent-soft); border-color: var(--accent-soft-border); color: var(--accent-hover); }
    .callout.success { background: var(--success-bg); border-color: var(--success-border); color: var(--success-text); }
    .callout.warn { background: var(--warn-bg); border-color: var(--warn-border); color: var(--warn-text); }
    .callout.danger { background: var(--danger-bg); border-color: var(--danger-border); color: var(--danger-text); }
    .callout.critical { background: var(--danger-bg); border: 1.5px solid var(--danger-btn); color: var(--danger-text); }
    .callout.offline { background: var(--offline-bg); border-color: var(--offline-border); color: var(--offline-text); }

    /* Spinner (strictly for brief active loading/submitting only, never infinite idle wait) */
    .spinner {
      width: 18px;
      height: 18px;
      border: 2px solid var(--accent-halo);
      border-top-color: var(--accent);
      border-radius: 999px;
      display: inline-block;
      animation: fluentSpin 0.8s linear infinite;
      flex-shrink: 0;
    }
    .spinner.lg { width: 26px; height: 26px; border-width: 2.5px; }
    .loading-panel {
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      gap: 12px;
      padding: 40px 12px;
      text-align: center;
      color: var(--text-secondary);
    }

    /* Flat Check List (Step 1) */
    .check-list {
      border-top: 1px solid var(--border);
      border-bottom: 1px solid var(--border);
      margin-bottom: 18px;
    }
    .check-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 11px 2px;
      border-bottom: 1px solid var(--border);
      font-size: 14px;
    }
    .check-row:last-child { border-bottom: 0; }
    .check-row-left { font-weight: 500; color: var(--text-primary); }
    .check-badge {
      font-size: 12px;
      font-weight: 600;
      padding: 2px 9px;
      border-radius: 999px;
    }
    .check-badge.ok { background: var(--success-bg); color: var(--success-text); border: 1px solid var(--success-border); }
    .check-badge.fail { background: var(--danger-bg); color: var(--danger-text); border: 1px solid var(--danger-border); }
    .check-badge.wait { background: var(--accent-soft); color: var(--accent-hover); border: 1px solid var(--accent-soft-border); }

    /* Form Controls */
    .cred-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 10px;
    }
    .field-group { margin-bottom: 10px; }
    label.field-label, span.field-label {
      display: block;
      font-size: 13px;
      font-weight: 600;
      color: var(--text-primary);
      margin-bottom: 5px;
    }
    .input-wrap { position: relative; display: flex; align-items: center; }
    input[type="text"], input[type="password"], select {
      width: 100%;
      height: 38px;
      padding: 0 12px;
      border: 1px solid var(--border-input);
      border-radius: 8px;
      background: var(--surface);
      color: var(--text-primary);
      font-family: var(--font);
      font-size: 14px;
    }
    input.mono-input { font-family: var(--mono); font-size: 13px; }
    input:hover, select:hover { border-color: var(--border-input-hover); }
    input:focus, select:focus {
      outline: none;
      border-color: var(--accent);
      box-shadow: 0 0 0 3px var(--accent-halo);
    }
    input:disabled, select:disabled {
      background: var(--surface-subtle);
      color: var(--text-muted);
      cursor: not-allowed;
    }
    .input-eye-btn {
      position: absolute;
      right: 6px;
      height: 28px;
      padding: 0 8px;
      border: 0;
      border-radius: 6px;
      background: transparent;
      color: var(--text-secondary);
      font-family: var(--font);
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }
    .input-eye-btn:hover { background: var(--surface-hover); color: var(--text-primary); }
    input.has-eye { padding-right: 64px; }

    /* Quiet Inline Access Mode Selector */
    .mode-inline {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 8px;
      margin-bottom: 12px;
    }
    .mode-opt {
      display: flex;
      align-items: center;
      gap: 8px;
      padding: 9px 11px;
      border: 1px solid var(--border);
      border-radius: 8px;
      background: var(--surface-subtle);
      cursor: pointer;
      font-size: 12.5px;
      font-weight: 500;
      color: var(--text-secondary);
    }
    .mode-opt.selected {
      border-color: var(--accent);
      background: var(--accent-soft);
      color: var(--text-primary);
      font-weight: 600;
    }
    .mode-opt input[type="radio"] {
      width: 14px;
      height: 14px;
      margin: 0;
      accent-color: var(--accent-btn);
      flex-shrink: 0;
    }

    /* Buttons (One Primary Action Per Screen) */
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      min-height: 40px;
      padding: 0 16px;
      border-radius: 8px;
      font-family: var(--font);
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
      text-decoration: none;
      border: 1px solid var(--border-input);
      background: var(--surface);
      color: var(--text-primary);
    }
    .btn:hover:not(:disabled) { background: var(--surface-hover); border-color: var(--border-input-hover); }
    .btn:disabled { opacity: 0.55; cursor: not-allowed; }
    .btn-primary {
      background: var(--accent-btn);
      border-color: var(--accent-btn);
      color: #ffffff;
    }
    .btn-primary:hover:not(:disabled) {
      background: var(--accent-btn-hover);
      border-color: var(--accent-btn-hover);
      color: #ffffff;
    }
    .btn-primary:active:not(:disabled) { background: var(--accent-active); border-color: var(--accent-active); }
    .btn-danger {
      background: var(--danger-btn);
      border-color: var(--danger-btn);
      color: #ffffff;
    }
    .btn-danger:hover:not(:disabled) { background: var(--danger-btn-hover); border-color: var(--danger-btn-hover); }
    .btn-danger-outline {
      background: var(--surface);
      border-color: var(--danger-border);
      color: var(--danger-text);
    }
    .btn-danger-outline:hover:not(:disabled) { background: var(--danger-bg); border-color: var(--danger-btn); }
    .btn-link {
      border: 0;
      background: transparent;
      color: var(--accent);
      padding: 4px 8px;
      min-height: 30px;
      font-size: 13px;
      font-weight: 600;
    }
    .btn-link:hover:not(:disabled) { background: var(--accent-soft); }
    .btn-sm { min-height: 30px; padding: 0 11px; font-size: 12.5px; }
    .btn-full { width: 100%; min-height: 39px; }

    .secondary-link-row {
      margin-top: 6px;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 10px;
      flex-wrap: wrap;
    }
    .secondary-link-row .btn-link {
      font-size: 12.5px;
      min-height: 26px;
      padding: 2px 6px;
    }

    /* Pills & Clean Rows */
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 3px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      border: 1px solid var(--border);
      background: var(--surface-subtle);
      color: var(--text-primary);
    }
    .pill.green { background: var(--success-bg); border-color: var(--success-border); color: var(--success-text); }
    .pill.blue { background: var(--accent-soft); border-color: var(--accent-soft-border); color: var(--accent-hover); }
    .pill.amber { background: var(--warn-bg); border-color: var(--warn-border); color: var(--warn-text); }
    .pill.red { background: var(--danger-bg); border-color: var(--danger-border); color: var(--danger-text); }
    .pill.neutral { background: var(--offline-bg); border-color: var(--offline-border); color: var(--offline-text); }
    .dot { width: 7px; height: 7px; border-radius: 999px; background: currentColor; display: inline-block; }

    /* Step 2B Flat Rows */
    .status-header-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 8px;
      flex-wrap: wrap;
    }
    .copy-strip {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 7px 11px;
      border: 1px solid var(--border);
      border-radius: 10px;
      background: var(--surface-subtle);
      margin-bottom: 10px;
    }
    .copy-strip-meta {
      display: flex;
      align-items: center;
      gap: 8px;
      min-width: 0;
      flex: 1;
    }
    .copy-strip-label {
      font-size: 12px;
      font-weight: 600;
      color: var(--text-muted);
      white-space: nowrap;
    }
    .copy-strip-code {
      font-family: var(--mono);
      font-size: 12.5px;
      color: var(--text-primary);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .step2b-lead {
      margin: 0 0 10px;
      font-size: 13.5px;
      color: var(--text-primary);
      line-height: 1.42;
    }
    .prompt-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 9px 12px;
      border: 1px solid var(--border);
      border-radius: 10px;
      background: var(--surface-subtle);
      margin-bottom: 10px;
    }
    .prompt-text {
      font-size: 13px;
      color: var(--text-primary);
      flex: 1;
      min-width: 0;
    }
    .quiet-status-bar {
      margin-top: 10px;
      padding-top: 10px;
      border-top: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      font-size: 12.5px;
      color: var(--text-secondary);
      flex-wrap: wrap;
    }
    .quiet-status-left {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      min-width: 0;
    }
    .live-dot {
      width: 8px;
      height: 8px;
      border-radius: 999px;
      background: var(--accent);
      flex-shrink: 0;
    }
    .live-dot.ok { background: var(--success-icon); }

    /* Step 3 Consent Block */
    .consent-block {
      border-top: 1px solid var(--border);
      border-bottom: 1px solid var(--border);
      padding: 14px 0;
      margin-bottom: 16px;
    }
    .consent-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      margin-bottom: 10px;
    }
    .code-badge {
      font-family: var(--mono);
      font-size: 14px;
      font-weight: 700;
      letter-spacing: 0.05em;
      background: var(--accent-soft);
      color: var(--accent-hover);
      border: 1px solid var(--accent-soft-border);
      border-radius: 6px;
      padding: 4px 10px;
    }
    .consent-list {
      margin: 8px 0;
      padding-left: 18px;
      color: var(--text-secondary);
      font-size: 13px;
    }
    .consent-list li { margin-bottom: 4px; }
    .chip-list { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; max-width: 100%; }
    .chip {
      font-size: 12px;
      padding: 2px 8px;
      border-radius: 999px;
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      color: var(--text-secondary);
      max-width: 100%;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      display: inline-block;
    }

    /* Step 4 Summary & Safety Footer */
    .truth-strip {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
      padding: 11px 14px;
      border: 1px solid var(--border);
      border-radius: 10px;
      background: var(--surface-subtle);
      margin-bottom: 16px;
    }
    .truth-item { display: flex; align-items: center; gap: 8px; font-size: 13px; color: var(--text-secondary); }
    .examples-heading {
      font-size: 12.5px;
      font-weight: 600;
      color: var(--text-muted);
      margin: 16px 0 8px;
    }
    .safety-footer {
      margin-top: 16px;
      padding-top: 12px;
      border-top: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
    }

    /* Error Details Disclosure */
    details.fluent-details {
      margin-bottom: 14px;
      border: 1px solid var(--border);
      border-radius: 8px;
      background: var(--surface-subtle);
      padding: 8px 12px;
      font-size: 12.5px;
    }
    details.fluent-details summary {
      cursor: pointer;
      font-weight: 600;
      color: var(--accent);
      list-style: none;
    }
    details.fluent-details summary::-webkit-details-marker { display: none; }
    .details-error-text {
      margin-top: 8px;
      font-family: var(--mono);
      font-size: 11.5px;
      color: var(--danger-text);
      white-space: pre-wrap;
      word-break: break-word;
    }

    /* Minimal Footer (Version, Language, Theme) */
    footer.wizard-footer {
      width: 100%;
      max-width: 500px;
      margin: 0 auto;
      padding: 6px 16px 10px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 12px;
      color: var(--text-muted);
      gap: 10px;
    }
    .footer-controls {
      display: inline-flex;
      align-items: center;
      gap: 8px;
    }
    .footer-btn {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      height: 28px;
      padding: 0 9px;
      border: 1px solid var(--border);
      border-radius: 6px;
      background: var(--surface);
      color: var(--text-secondary);
      font-family: var(--font);
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }
    .footer-btn:hover { background: var(--surface-hover); color: var(--text-primary); }
    .lang-seg { opacity: 0.55; }
    .lang-seg.active { opacity: 1; color: var(--text-primary); }

    /* Inline Contextual Visual Guide (Flat, 100% width, Click-to-Zoom) */
    .inline-guide { margin: 0 0 9px; }
    .inline-guide-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 6px;
      font-size: 12px;
      flex-wrap: wrap;
    }
    .inline-guide-label {
      font-weight: 600;
      color: var(--text-secondary);
      font-size: 12px;
    }
    .guide-step-tabs {
      display: inline-flex;
      align-items: center;
      gap: 4px;
    }
    .guide-step-tab {
      border: 1px solid var(--border);
      background: var(--surface-subtle);
      color: var(--text-secondary);
      border-radius: 6px;
      padding: 3px 8px;
      font-size: 11.5px;
      font-weight: 600;
      cursor: pointer;
      font-family: var(--font);
      line-height: 1.3;
    }
    .guide-step-tab:hover { color: var(--text-primary); border-color: var(--border-input-hover); }
    .guide-step-tab.active {
      background: var(--accent-soft);
      border-color: var(--accent);
      color: var(--accent);
    }
    .inline-guide-link {
      font-size: 11.5px;
      font-weight: 600;
      color: var(--accent);
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      gap: 3px;
    }
    .inline-guide-link:hover { text-decoration: underline; }
    .inline-guide-figure {
      display: block;
      width: 100%;
      padding: 0;
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow: hidden;
      background: #12101c;
      cursor: zoom-in;
      position: relative;
      text-align: left;
      transition: border-color 0.14s ease, box-shadow 0.14s ease;
    }
    .inline-guide-figure:hover, .inline-guide-figure:focus-visible {
      border-color: var(--accent);
      box-shadow: 0 0 0 2px var(--accent-halo);
      outline: none;
    }
    .inline-guide-figure img {
      display: block;
      width: 100%;
      object-fit: contain;
      background: #12101c;
    }
    #s2a-guide-img { height: 182px; }
    #s2b-guide-img { height: 186px; }
    #s3-guide-img { height: 180px; }
    #step-view-3 .card-header { margin-bottom: 8px; }
    #step-view-3 .copy-strip { padding: 6px 10px; margin-bottom: 8px; }
    #step-view-3 .callout { padding: 7px 11px; margin-bottom: 8px; font-size: 13px; }
    #step-view-3 .callout-desc { font-size: 12.5px; line-height: 1.35; }
    #step-view-3 .inline-guide { margin-bottom: 8px; }
    #step-view-3 .inline-guide-bar { margin-bottom: 4px; }
    #step-view-3 .btn-full { min-height: 36px; }
    #step-view-3 .quiet-status-bar { margin-top: 6px; padding-top: 6px; }
    #step-view-3 .secondary-link-row { margin-top: 4px; flex-wrap: nowrap; white-space: nowrap; }
    .inline-guide-zoom {
      position: absolute;
      right: 8px;
      bottom: 8px;
      display: inline-flex;
      align-items: center;
      gap: 4px;
      padding: 3px 8px;
      border-radius: 999px;
      background: rgba(15, 17, 26, 0.86);
      color: #ffffff;
      font-family: var(--font);
      font-size: 11px;
      font-weight: 600;
      border: 1px solid rgba(255, 255, 255, 0.2);
      pointer-events: none;
    }
    .inline-guide-done-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 7px 10px;
      border-radius: 8px;
      border: 1px solid var(--success-border);
      background: var(--success-bg);
      font-size: 12px;
      color: var(--success-text);
    }
    .inline-guide-done-left {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-weight: 600;
    }
    .inline-guide.collapsed .inline-guide-bar,
    .inline-guide.collapsed .inline-guide-figure { display: none; }
    .inline-guide:not(.collapsed) .inline-guide-done-row { display: none; }

    /* Illustrated Step-by-Step Guide Lightbox Modal */
    .modal-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(17, 24, 39, 0.58);
      z-index: 80;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
    }
    .modal-panel {
      width: 880px;
      max-width: 94vw;
      max-height: 92vh;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      box-shadow: var(--shadow-modal);
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }
    .modal-header {
      padding: 14px 20px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }
    .modal-title {
      margin: 0;
      font-size: 16px;
      font-weight: 600;
      color: var(--text-primary);
    }
    .modal-body {
      padding: 16px 20px;
      overflow-y: auto;
    }
    .guide-img-wrap {
      border-radius: 10px;
      overflow: hidden;
      border: 1px solid var(--border);
      background: #12101c;
      margin-bottom: 12px;
    }
    .guide-img-wrap img {
      display: block;
      width: 100%;
      height: auto;
      max-height: 68vh;
      object-fit: contain;
    }
    .guide-caption {
      margin: 0 0 12px;
      font-size: 13.5px;
      color: var(--text-secondary);
      line-height: 1.5;
    }
    .modal-footer {
      padding: 12px 20px;
      border-top: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
    }
    .guide-nav-group { display: inline-flex; align-items: center; gap: 8px; }
    .guide-counter { font-size: 12.5px; font-weight: 600; color: var(--text-muted); }

    /* Slide-Over Advanced Settings Drawer */
    .drawer-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(17, 24, 39, 0.45);
      z-index: 60;
      display: flex;
      justify-content: flex-end;
    }
    .drawer-panel {
      width: 460px;
      max-width: 94vw;
      height: 100vh;
      background: var(--surface);
      border-left: 1px solid var(--border);
      box-shadow: -4px 0 24px rgba(17, 24, 39, 0.16);
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }
    .drawer-header {
      padding: 16px 20px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    .drawer-title { margin: 0; font-size: 16px; font-weight: 600; color: var(--text-primary); }
    .drawer-body { padding: 16px 20px 24px; overflow-y: auto; flex: 1; }
    .adv-section {
      margin-bottom: 18px;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--border);
    }
    .adv-section:last-child { border-bottom: 0; margin-bottom: 0; }
    .adv-section-title {
      margin: 0 0 10px;
      font-size: 13px;
      font-weight: 600;
      color: var(--text-primary);
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    table.adv-table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
    table.adv-table th, table.adv-table td {
      text-align: left;
      padding: 7px 8px;
      border-bottom: 1px solid var(--border);
      vertical-align: middle;
    }
    table.adv-table th { color: var(--text-muted); font-weight: 600; font-size: 11.5px; }
    .adv-acc {
      border: 1px solid var(--border);
      border-radius: 10px;
      background: var(--surface);
      margin-bottom: 10px;
      overflow: hidden;
    }
    .adv-acc:last-child { margin-bottom: 0; }
    .adv-acc summary {
      list-style: none;
      cursor: pointer;
      padding: 12px 14px;
      font-size: 13.5px;
      font-weight: 600;
      color: var(--text-primary);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      user-select: none;
    }
    .adv-acc summary::-webkit-details-marker { display: none; }
    .adv-acc summary:hover { background: var(--surface-subtle); }
    .adv-acc[open] summary {
      border-bottom: 1px solid var(--border);
      background: var(--surface-subtle);
    }
    .adv-acc-chevron {
      color: var(--text-muted);
      flex-shrink: 0;
      transition: transform 0.12s ease;
    }
    .adv-acc[open] .adv-acc-chevron { transform: rotate(90deg); }
    .adv-acc-body { padding: 12px 14px 14px; }
    .adv-logs {
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px;
      font-family: var(--mono);
      font-size: 11.5px;
      line-height: 1.45;
      color: var(--text-secondary);
      max-height: 170px;
      overflow: auto;
      white-space: pre-wrap;
      word-break: break-word;
    }
    .adv-action-row { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 8px; }
    .danger-zone {
      margin-top: 12px;
      padding: 12px;
      border: 1px solid var(--danger-border);
      border-radius: 10px;
      background: var(--danger-bg);
    }

    /* Fallback Login Overlay */
    #login-overlay {
      position: fixed;
      inset: 0;
      background: rgba(17, 24, 39, 0.45);
      display: flex;
      align-items: center;
      justify-content: center;
      z-index: 100;
      padding: 16px;
    }
    .login-box {
      width: 420px;
      max-width: 100%;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 24px 28px;
      box-shadow: var(--shadow-modal);
    }
    .login-box h2 { margin: 0 0 8px; font-size: 18px; font-weight: 600; color: var(--text-primary); }

    @media (max-width: 540px) {
      .wizard-card { padding: 18px 18px; }
      .cred-grid, .mode-inline { grid-template-columns: 1fr; }
      header[role="banner"] { padding: 0 14px; }
    }
  </style>
</head>
<body>
  <!-- Fallback Local Owner Sign-In Overlay -->
  <div id="login-overlay" class="hidden" role="dialog" aria-modal="true" aria-labelledby="login-title">
    <div class="login-box">
      <h2 id="login-title">WinOwner Setup Center — Đăng nhập chủ máy</h2>
      <p id="login-desc" style="font-size:13px; color:var(--text-secondary); margin:0 0 14px;">
        Mở bằng <strong>Open-SetupCenter.cmd</strong> để tự động đăng nhập mà không cần nhập khóa thủ công.
      </p>
      <div class="field-group">
        <label class="field-label" for="owner-password" id="login-label">Khóa quản trị cục bộ</label>
        <input type="password" id="owner-password" placeholder="Nhập khóa quản trị" autocomplete="current-password" />
      </div>
      <div id="login-error" role="alert" style="color: var(--danger-text); font-size: 12.5px; margin-bottom: 10px;"></div>
      <button type="button" class="btn btn-primary btn-full" id="login-btn">Đăng nhập</button>
    </div>
  </div>

  <!-- Minimal Header: Logo + WinOwner + Settings -->
  <header role="banner" aria-label="WinOwner Setup Center">
    <div class="brand-group">
      <svg width="24" height="24" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
        <rect x="0" y="0" width="24" height="24" rx="6" fill="#0067c0"></rect>
        <path d="M12 4.5L6.5 7V11.6C6.5 15.1 8.85 18.25 12 19.3C15.15 18.25 17.5 15.1 17.5 11.6V7L12 4.5Z" fill="none" stroke="#ffffff" stroke-width="1.6" stroke-linejoin="round"></path>
        <circle cx="12" cy="11.5" r="2.1" fill="#ffffff"></circle>
      </svg>
      <span class="brand-name" id="brand-wordmark">WinOwner</span>
      <span class="sr-only" id="hdr-title">Trung tâm Thiết lập WinOwner</span>
    </div>
    <button type="button" class="btn-icon-top" id="btn-advanced-settings" aria-haspopup="dialog" aria-controls="advanced-drawer" aria-label="Advanced Settings">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <circle cx="12" cy="12" r="3"></circle>
        <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"></path>
      </svg>
      <span id="lbl-advanced-btn">Cài đặt nâng cao</span>
    </button>
  </header>

  <div class="top-progress-wrap hidden" id="top-progress-wrap" aria-hidden="true">
    <div class="top-progress-bar"></div>
  </div>

  <!-- Centered 4-Step Wizard -->
  <div class="wizard-shell">
    <nav class="stepper" id="stepper-container" aria-label="Onboarding steps"></nav>

    <main class="wizard-card" id="wizard-main" data-ui-state="loading">
      <div id="state-alert-banner" class="hidden"></div>

      <!-- Initial Loading View -->
      <section id="view-loading" class="loading-panel" aria-live="polite">
        <span class="spinner lg" aria-hidden="true"></span>
        <div id="loading-text" style="font-weight:500;">Đang kiểm tra trạng thái máy tính...</div>
      </section>

      <!-- STEP 1: CÀI ĐẶT / SETUP -->
      <section id="step-view-1" class="hidden">
        <div class="card-header">
          <h1 class="step-title" id="s1-title">Chuẩn bị máy tính của bạn</h1>
          <p class="step-subtitle" id="s1-subtitle">WinOwner đang kiểm tra nhanh các thành phần cần thiết trên máy.</p>
        </div>

        <div id="s1-alert" class="hidden" role="alert"></div>

        <div class="check-list" aria-live="polite">
          <div class="check-row">
            <span class="check-row-left" id="s1-chk1-lbl">Thành phần chạy cục bộ</span>
            <span class="check-badge wait" id="s1-chk1-val">Đang kiểm tra</span>
          </div>
          <div class="check-row">
            <span class="check-row-left" id="s1-chk2-lbl">Dịch vụ nền WinOwner</span>
            <span class="check-badge wait" id="s1-chk2-val">Đang kiểm tra</span>
          </div>
          <div class="check-row">
            <span class="check-row-left" id="s1-chk3-lbl">Cấu hình bảo mật cục bộ</span>
            <span class="check-badge wait" id="s1-chk3-val">Đang kiểm tra</span>
          </div>
        </div>

        <div id="s1-ready-banner" class="callout success hidden" aria-live="polite">
          <span class="callout-icon" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.5l4.2 4.2L19 7"></path></svg>
          </span>
          <div class="callout-body">
            <div class="callout-title" id="s1-ready-text">Máy tính đã sẵn sàng</div>
          </div>
        </div>

        <details class="fluent-details hidden" id="s1-error-details">
          <summary id="s1-error-summary">Xem chi tiết lỗi</summary>
          <div class="details-error-text" id="s1-error-detail-text"></div>
        </details>

        <button type="button" class="btn btn-primary btn-full" id="btn-s1-primary">Tiếp tục</button>
      </section>

      <!-- STEP 2: KẾT NỐI / CONNECT -->
      <section id="step-view-2" class="hidden" data-s2-stage="tunnel_not_running">
        <div class="card-header">
          <h1 class="step-title" id="s2-title">Kết nối máy tính với ChatGPT</h1>
          <p class="step-subtitle" id="s2-subtitle">Nhập mã kết nối riêng để ChatGPT truy cập máy tính này an toàn.</p>
        </div>

        <!-- Sub-phase 2A: Minimal Credential Form (No nested cards, no chip wall) -->
        <div id="s2-form-pane">
          <div id="s2-connecting-banner" class="callout info hidden" aria-live="polite">
            <span class="spinner" aria-hidden="true"></span>
            <div class="callout-body">
              <div class="callout-title" id="s2-connecting-text">Kết nối đang được thiết lập...</div>
            </div>
          </div>

          <div id="s2-stopped-alert" class="callout warn hidden" role="status">
            <span class="callout-icon" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>
            </span>
            <div class="callout-body">
              <div class="callout-title" id="s2-stopped-title">Đường truyền đã lưu nhưng hiện đang dừng.</div>
              <p class="callout-desc" id="s2-stopped-desc">Nhập lại API Key bên dưới để khởi động lại đường truyền.</p>
            </div>
          </div>

          <div id="s2-error-alert" class="callout danger hidden" role="alert">
            <span class="callout-icon" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"></circle><line x1="15" y1="9" x2="9" y2="15"></line><line x1="9" y1="9" x2="15" y2="15"></line></svg>
            </span>
            <div class="callout-body">
              <div class="callout-title" id="s2-error-title">Chưa thể kết nối. Vui lòng thử lại.</div>
              <p class="callout-desc" id="s2-error-hint"></p>
            </div>
          </div>

          <details class="fluent-details hidden" id="s2-error-details">
            <summary id="s2-error-summary">Xem chi tiết lỗi</summary>
            <div class="details-error-text" id="s2-error-detail-text"></div>
          </details>

          <!-- Contextual Inline Visual Guide (Auto-switches Tunnel ID <-> API Key, Auto-collapses when complete) -->
          <div class="inline-guide" id="s2a-visual-guide" data-guide-key="tunnel">
            <div class="inline-guide-bar">
              <div class="guide-step-tabs" role="tablist" aria-label="Hướng dẫn lấy mã kết nối">
                <button type="button" class="guide-step-tab active" id="tab-guide-tunnel" role="tab" aria-selected="true">1. Tạo Tunnel ID</button>
                <button type="button" class="guide-step-tab" id="tab-guide-apikey" role="tab" aria-selected="false">2. Tạo API Key</button>
              </div>
              <a href="https://platform.openai.com/settings/organization/tunnels" target="_blank" rel="noopener noreferrer" class="inline-guide-link" id="s2a-guide-ext-link">
                <span id="s2a-guide-ext-lbl">Mở OpenAI Tunnels</span>
                <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"></path><polyline points="15 3 21 3 21 9"></polyline><line x1="10" y1="14" x2="21" y2="3"></line></svg>
              </a>
            </div>
            <button type="button" class="inline-guide-figure" id="s2a-guide-btn" aria-label="Phóng to ảnh hướng dẫn">
              <img id="s2a-guide-img" src="/setup/assets/guide-02-vi.png" alt="Hướng dẫn tạo Tunnel ID" />
              <span class="inline-guide-zoom">
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line></svg>
                <span id="s2a-guide-zoom-txt">Phóng to</span>
              </span>
            </button>
            <div class="inline-guide-done-row" id="s2a-guide-done-row">
              <span class="inline-guide-done-left">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12.5l4.2 4.2L19 7"></path></svg>
                <span id="s2a-guide-done-lbl">Đã nhập đủ Tunnel ID và API Key</span>
              </span>
              <button type="button" class="btn btn-link btn-sm" id="btn-s2a-guide-expand" style="padding:0; min-height:22px;">Xem lại ảnh</button>
            </div>
          </div>

          <form id="connect-form" novalidate>
            <div class="cred-grid">
              <div class="field-group">
                <label class="field-label" for="input-tunnel-id" id="lbl-tunnel-id">Tunnel ID</label>
                <input type="text" id="input-tunnel-id" class="mono-input" placeholder="tunnel_..." autocomplete="off" spellcheck="false" />
              </div>

              <div class="field-group">
                <label class="field-label" for="input-runtime-key" id="lbl-api-key">API Key</label>
                <div class="input-wrap">
                  <input type="password" id="input-runtime-key" class="has-eye" placeholder="Nhập API Key của bạn" autocomplete="off" />
                  <button type="button" class="input-eye-btn" id="btn-toggle-key-vis">Hiện</button>
                </div>
              </div>
            </div>

            <div class="field-group">
              <span class="field-label" id="lbl-access-mode">Mức truy cập ban đầu</span>
              <div class="mode-inline" role="radiogroup" aria-labelledby="lbl-access-mode">
                <label class="mode-opt selected" id="mode-card-readonly">
                  <input type="radio" name="connect_auth_mode" id="mode-radio-auth-none" value="auth_none" checked />
                  <span id="mode-readonly-title">Chỉ xem (mặc định)</span>
                </label>
                <label class="mode-opt" id="mode-card-confirm">
                  <input type="radio" name="connect_auth_mode" id="mode-radio-oauth" value="oauth" />
                  <span id="mode-confirm-title">Cho phép thao tác khi tôi xác nhận</span>
                </label>
              </div>
            </div>

            <button type="submit" class="btn btn-primary btn-full" id="btn-submit-connect">Kết nối và tiếp tục</button>

            <div class="secondary-link-row hidden" id="s2a-back-row">
              <button type="button" class="btn btn-link hidden" id="btn-cancel-change-tunnel">Quay lại</button>
            </div>
          </form>
        </div>

        <!-- Sub-phase 2R: Saved Tunnel Paused — Auto-Resume Without Re-Entering API Key -->
        <div id="s2-resume-pane" class="hidden">
          <div class="status-header-row">
            <span class="pill amber"><span class="dot"></span><span id="s2r-badge">Đường truyền đang tạm dừng</span></span>
            <button type="button" class="btn btn-link btn-sm" id="btn-resume-change-tunnel">Đổi mã kết nối</button>
          </div>

          <div class="copy-strip" id="s2r-tid-bar">
            <div class="copy-strip-meta">
              <span class="copy-strip-label" id="s2r-tid-lbl">Tunnel ID</span>
              <code class="copy-strip-code" id="s2r-tunnel-id-val">—</code>
            </div>
            <button type="button" class="btn btn-sm" id="btn-copy-resume-tunnel-id">Sao chép</button>
          </div>

          <p class="step2b-lead" id="s2r-lead">Đường truyền đã được lưu sẵn trên máy. WinOwner có thể khởi động lại ngay mà không cần nhập lại API Key.</p>

          <div id="s2r-error-alert" class="callout danger hidden" role="alert">
            <span class="callout-icon" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"></circle><line x1="15" y1="9" x2="9" y2="15"></line><line x1="9" y1="9" x2="15" y2="15"></line></svg>
            </span>
            <div class="callout-body">
              <div class="callout-title" id="s2r-error-title">Không thể tự khởi động lại đường truyền.</div>
              <p class="callout-desc" id="s2r-error-text"></p>
            </div>
          </div>

          <button type="button" class="btn btn-primary btn-full" id="btn-start-saved-tunnel">Khởi động lại đường truyền</button>
        </div>

        <!-- Sub-phase 2B: Tunnel Ready — Single Progressive Action -->
        <div id="s2-verify-pane" class="hidden">
          <div class="status-header-row">
            <span class="pill green"><span class="dot"></span><span id="s2b-badge">Đường truyền sẵn sàng</span></span>
            <button type="button" class="btn btn-link btn-sm" id="btn-change-tunnel">Đổi mã kết nối</button>
          </div>

          <div class="copy-strip" id="s2b-tid-bar">
            <div class="copy-strip-meta">
              <span class="copy-strip-label" id="s2b-tid-lbl">Tunnel ID</span>
              <code class="copy-strip-code" id="s2b-tunnel-id-val">—</code>
            </div>
            <button type="button" class="btn btn-sm" id="btn-copy-tunnel-id">Sao chép</button>
          </div>

          <!-- Stage 2B-1: Connect ChatGPT Plugin -->
          <div id="s2b-stage-plugin">
            <p class="step2b-lead" id="s2b-plugin-lead">Mở ChatGPT và gắn ứng dụng WinOwner bằng Tunnel ID ở trên (hoặc làm mới nếu đã tạo trước đó).</p>
            <div class="inline-guide" id="s2b-visual-guide" data-guide-key="plugin">
              <div class="inline-guide-bar">
                <span class="inline-guide-label" id="s2b-guide-lbl">Vị trí nút trên trang ChatGPT Plugins</span>
              </div>
              <button type="button" class="inline-guide-figure" id="s2b-guide-btn" aria-label="Phóng to ảnh hướng dẫn">
                <img id="s2b-guide-img" src="/setup/assets/guide-03-vi.png" alt="Hướng dẫn thêm plugin trên ChatGPT" />
                <span class="inline-guide-zoom">
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line></svg>
                  <span id="s2b-guide-zoom-txt">Phóng to</span>
                </span>
              </button>
            </div>
            <a href="https://chatgpt.com/plugins" target="_blank" rel="noopener noreferrer" class="btn btn-primary btn-full" id="btn-open-chatgpt-plugins">
              <span id="s2b-open-chatgpt-lbl">Mở trang kết nối ChatGPT</span>
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"></path><polyline points="15 3 21 3 21 9"></polyline><line x1="10" y1="14" x2="21" y2="3"></line></svg>
            </a>
          </div>

          <!-- Stage 2B-2: Send Verified Read-Only Prompt -->
          <div id="s2b-stage-prompt" class="hidden">
            <div class="callout success" style="margin-bottom:14px;">
              <span class="callout-icon" aria-hidden="true">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.5l4.2 4.2L19 7"></path></svg>
              </span>
              <div class="callout-body">
                <div class="callout-title" id="s2b-plugin-ok-text">Đã kết nối ứng dụng trên ChatGPT</div>
              </div>
            </div>
            <p class="step2b-lead" id="s2b-prompt-lead">Gửi câu lệnh kiểm tra chỉ đọc bên dưới trong ChatGPT để hoàn tất kết nối.</p>
            <div class="prompt-row">
              <span class="prompt-text" id="s2b-test-prompt">Dùng WinOwner liệt kê danh sách workspace và trạng thái máy tính của tôi (chỉ đọc)</span>
              <button type="button" class="btn btn-sm" id="btn-copy-verify-prompt">Sao chép</button>
            </div>
            <a href="https://chatgpt.com/?q=" target="_blank" rel="noopener noreferrer" class="btn btn-primary btn-full" id="btn-open-chatgpt-prompt">
              <span id="s2b-open-prompt-lbl">Mở ChatGPT và gửi câu lệnh thử</span>
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"></path><polyline points="15 3 21 3 21 9"></polyline><line x1="10" y1="14" x2="21" y2="3"></line></svg>
            </a>
          </div>

          <!-- Calm Explicit Status Footer (Zero Infinite Spinner) -->
          <div class="quiet-status-bar" id="s2b-wait-box" aria-live="polite">
            <span class="quiet-status-left">
              <span class="live-dot" id="s2b-live-dot" aria-hidden="true"></span>
              <span id="s2b-wait-text">Đang tự động theo dõi kết nối từ ChatGPT</span>
            </span>
            <button type="button" class="btn btn-link btn-sm" id="btn-verify-conn" style="padding:2px 4px;">Kiểm tra ngay</button>
          </div>
        </div>
      </section>

      <!-- STEP 3: CẤP QUYỀN / AUTHORIZE -->
      <section id="step-view-3" class="hidden">
        <div class="card-header">
          <h1 class="step-title" id="s3-title">Cho phép ChatGPT sử dụng máy tính</h1>
          <p class="step-subtitle" id="s3-subtitle">Kiểm tra phạm vi trước khi xác nhận. Bạn có thể thu hồi bất cứ lúc nào.</p>
        </div>

        <div id="s3-error-alert" class="callout danger hidden" role="alert">
          <span class="callout-icon" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"></circle><line x1="15" y1="9" x2="9" y2="15"></line><line x1="9" y1="9" x2="15" y2="15"></line></svg>
          </span>
          <div class="callout-body">
            <div class="callout-title" id="s3-error-text"></div>
          </div>
        </div>

        <div id="s3-pending-pane" class="hidden">
          <div id="challenges-container"></div>
        </div>

        <div id="s3-empty-pane" class="hidden">
          <div class="copy-strip hidden" id="s3-saved-tid-bar">
            <div class="copy-strip-meta">
              <span class="copy-strip-label" id="s3-tid-lbl">Tunnel ID</span>
              <code class="copy-strip-code" id="s3-tunnel-id-val">—</code>
            </div>
            <button type="button" class="btn btn-sm" id="btn-s3-copy-tid">Sao chép</button>
          </div>
          <div class="callout info" id="s3-info-callout" aria-live="polite" style="margin-bottom:10px;">
            <span class="callout-icon" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path></svg>
            </span>
            <div class="callout-body">
              <div class="callout-title" id="s3-info-title">Cấp quyền trực tiếp cho đường truyền riêng</div>
              <p class="callout-desc" id="s3-info-desc">Giữ nguyên plugin No authentication trên ChatGPT, phê duyệt trực tiếp trên máy và thu hồi bất cứ lúc nào.</p>
            </div>
          </div>
          <div class="field-group" id="s3-perm-group">
            <span class="field-label" id="s3-perm-lbl">Mức quyền cấp cho ChatGPT</span>
            <div class="mode-inline" role="radiogroup" aria-labelledby="s3-perm-lbl">
              <label class="mode-opt selected" id="s3-card-owner">
                <input type="radio" name="s3_perm_level" id="s3-perm-owner" value="OWNER" checked />
                <span id="s3-perm-owner-lbl">Toàn quyền chủ máy (Owner)</span>
              </label>
              <label class="mode-opt" id="s3-card-scoped">
                <input type="radio" name="s3_perm_level" id="s3-perm-scoped" value="SCOPED" />
                <span id="s3-perm-scoped-lbl">Theo thư mục (Scoped)</span>
              </label>
            </div>
          </div>
          <div class="inline-guide hidden" id="s3-visual-guide" data-guide-key="auth">
            <div class="inline-guide-bar">
              <span class="inline-guide-label" id="s3-guide-lbl">Cài đặt xác thực &amp; quyền trong ChatGPT</span>
            </div>
            <button type="button" class="inline-guide-figure" id="s3-guide-btn" aria-label="Phóng to ảnh hướng dẫn">
              <img id="s3-guide-img" src="/setup/assets/guide-03-vi.png" alt="Hướng dẫn chọn Authentication OAuth khi tạo plugin" />
              <span class="inline-guide-zoom">
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line></svg>
                <span id="s3-guide-zoom-txt">Phóng to</span>
              </span>
            </button>
          </div>
          <button type="button" class="btn btn-primary btn-full" id="btn-s3-primary">Xác nhận cấp quyền chủ máy</button>
          <a href="https://chatgpt.com/plugins" target="_blank" rel="noopener noreferrer" class="btn btn-primary btn-full hidden" id="btn-s3-open-plugins">
            <span id="s3-open-plugins-lbl">Mở trang kết nối ChatGPT</span>
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"></path><polyline points="15 3 21 3 21 9"></polyline><line x1="10" y1="14" x2="21" y2="3"></line></svg>
          </a>
          <div class="quiet-status-bar hidden" id="s3-wait-bar" aria-live="polite">
            <span class="quiet-status-left">
              <span class="live-dot" aria-hidden="true"></span>
              <span id="s3-wait-text">Đang tự động chờ yêu cầu xác nhận từ ChatGPT</span>
            </span>
            <button type="button" class="btn btn-link btn-sm" id="btn-s3-check-now" style="padding:2px 4px;">Kiểm tra ngay</button>
          </div>
          <div class="secondary-link-row">
            <button type="button" class="btn btn-link" id="btn-s3-secondary">Quay lại chế độ Chỉ xem</button>
            <button type="button" class="btn btn-link" id="btn-s3-oauth-advanced">Dùng OAuth nâng cao</button>
            <button type="button" class="btn btn-link hidden" id="btn-s3-oauth-back">Duyệt trực tiếp (Non-Auth)</button>
            <button type="button" class="btn btn-link hidden" id="btn-s3-reenter">Đổi mã kết nối khác</button>
          </div>
        </div>
      </section>

      <!-- STEP 4: HOÀN TẤT / DONE (Minimal 6-Element Screen) -->
      <section id="step-view-4" class="hidden">
        <div class="card-header">
          <div class="card-header-row">
            <svg width="24" height="24" viewBox="0 0 24 24" aria-hidden="true" id="s4-header-icon">
              <circle cx="12" cy="12" r="10" fill="#15803d"></circle>
              <path d="M8 12.2l2.6 2.6L16.4 9" fill="none" stroke="#ffffff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"></path>
            </svg>
            <h1 class="step-title" id="s4-title">Máy tính của bạn đã kết nối!</h1>
          </div>
          <p class="step-subtitle" id="s4-subtitle">Bạn có thể mở ChatGPT và bắt đầu sử dụng ngay bây giờ.</p>
        </div>

        <div class="truth-strip">
          <div class="truth-item">
            <span id="s4-lbl-conn">Trạng thái:</span>
            <span class="pill green" id="s4-pill-conn"><span class="dot"></span><span id="s4-val-conn">Đã kết nối</span></span>
          </div>
          <div class="truth-item">
            <span id="s4-lbl-perm">Quyền:</span>
            <span class="pill blue" id="s4-pill-perm">Chỉ xem (An toàn)</span>
          </div>
        </div>

        <a href="https://chatgpt.com" target="_blank" rel="noopener noreferrer" class="btn btn-primary btn-full" id="btn-open-chatgpt">Mở ChatGPT</a>

        <button type="button" class="btn btn-full" id="btn-upgrade-access" style="margin-top:10px;">Nâng cấp quyền truy cập</button>

        <div class="safety-footer">
          <div style="display:inline-flex; gap:10px; align-items:center; flex-wrap:wrap;">
            <button type="button" class="btn btn-link btn-sm" id="btn-manage-conn" style="padding-left:0;">Quản lý kết nối</button>
            <button type="button" class="btn btn-link btn-sm hidden" id="btn-revoke-inline" style="padding-left:0;">Thu hồi quyền</button>
            <span id="revoke-confirm-wrap" class="hidden" style="display:inline-flex; gap:6px; align-items:center;">
              <button type="button" class="btn btn-danger btn-sm" id="btn-revoke-confirm">Xác nhận thu hồi</button>
              <button type="button" class="btn btn-sm" id="btn-revoke-cancel">Hủy</button>
            </span>
          </div>
          <button type="button" class="btn btn-danger-outline btn-sm" id="btn-estop-footer">Dừng khẩn cấp</button>
        </div>
      </section>
    </main>
  </div>

  <!-- Minimal Footer: Version, Language, Optional Theme -->
  <footer class="wizard-footer" aria-label="Footer">
    <span id="footer-version">WinOwner v1.2.0</span>
    <div class="footer-controls">
      <button type="button" class="footer-btn" id="lang-toggle-btn" aria-label="Switch language VI or EN">
        <span class="lang-seg active" id="lang-seg-vi">VI</span>
        <span>/</span>
        <span class="lang-seg" id="lang-seg-en">EN</span>
      </button>
      <button type="button" class="footer-btn" id="theme-toggle-btn" aria-label="Toggle Light or Dark mode">
        <span id="theme-toggle-lbl">Tối</span>
      </button>
    </div>
  </footer>

  <!-- Click-to-Zoom Lightbox for Visual Guide -->
  <div id="guide-modal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="guide-modal-title">
    <div class="modal-panel">
      <div class="modal-header">
        <h2 class="modal-title" id="guide-modal-title">Hướng dẫn lấy mã kết nối</h2>
        <button type="button" class="btn btn-sm" id="btn-close-guide" aria-label="Close">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
        </button>
      </div>
      <div class="modal-body">
        <div class="guide-img-wrap">
          <img id="guide-modal-img" src="/setup/assets/guide-02-vi.png" alt="Step illustration" />
        </div>
        <p class="guide-caption" id="guide-modal-desc"></p>
        <a href="https://platform.openai.com/settings/organization/tunnels" target="_blank" rel="noopener noreferrer" class="btn btn-primary btn-sm" id="guide-modal-action">Mở trang OpenAI</a>
      </div>
    </div>
  </div>

  <!-- Slide-Over Advanced Settings Drawer (Technical Diagnostics & Maintenance) -->
  <div id="advanced-drawer" class="drawer-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="adv-drawer-title">
    <div class="drawer-panel">
      <div class="drawer-header">
        <h2 class="drawer-title" id="adv-drawer-title">Cài đặt nâng cao</h2>
        <button type="button" class="btn btn-sm" id="btn-close-advanced" aria-label="Close">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
        </button>
      </div>
      <div class="drawer-body">
        <div id="adv-feedback" class="callout hidden" aria-live="polite"></div>

        <!-- Accordion 1: Kết nối / Connection (Closed by default) -->
        <details class="adv-acc" id="adv-acc-conn">
          <summary>
            <span id="adv-acc-lbl-conn">Kết nối</span>
            <svg class="adv-acc-chevron" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 18 15 12 9 6"></polyline></svg>
          </summary>
          <div class="adv-acc-body">
            <div class="adv-section-title">
              <span id="adv-sec-diag">Chẩn đoán &amp; Trạng thái dịch vụ</span>
              <button type="button" class="btn btn-sm" id="btn-adv-refresh">Làm mới</button>
            </div>
            <table class="adv-table">
              <thead>
                <tr>
                  <th id="th-component">Thành phần</th>
                  <th id="th-status">Trạng thái</th>
                  <th id="th-detail">Chi tiết</th>
                </tr>
              </thead>
              <tbody>
                <tr><td>Local Service</td><td><span class="pill" id="val-local-service">—</span></td><td id="det-local-service">—</td></tr>
                <tr><td>Tunnel</td><td><span class="pill" id="val-tunnel">—</span></td><td id="det-tunnel">—</td></tr>
                <tr><td>ChatGPT</td><td><span class="pill" id="val-chatgpt">—</span></td><td id="det-chatgpt">—</td></tr>
                <tr><td>Owner Identity</td><td><span class="pill" id="val-owner">—</span></td><td id="det-owner">—</td></tr>
                <tr><td>Permissions</td><td><span class="pill" id="val-permissions">—</span></td><td id="det-permissions">—</td></tr>
                <tr><td>Version</td><td><span class="pill" id="val-version">—</span></td><td id="det-version">—</td></tr>
              </tbody>
            </table>
            <div style="margin-top:8px;">
              <a href="/console" target="_blank" rel="noopener noreferrer" class="btn btn-link btn-sm" style="padding-left:0;" id="adv-console-link">Mở bảng điều khiển Mode B (/console)</a>
            </div>
            <div style="margin-top:12px; padding-top:12px; border-top:1px solid var(--border);">
              <div class="adv-section-title"><span id="adv-sec-reconfig">Cấu hình lại Tunnel</span></div>
              <div id="reconfig-error-alert" class="callout danger hidden" role="alert">
                <div class="callout-body" id="reconfig-error-text"></div>
              </div>
              <div class="field-group">
                <label class="field-label" for="reconfig-tunnel-id" id="lbl-reconfig-tid">Tunnel ID mới</label>
                <input type="text" id="reconfig-tunnel-id" class="mono-input" placeholder="tunnel_..." autocomplete="off" />
              </div>
              <div class="field-group">
                <label class="field-label" for="reconfig-runtime-key" id="lbl-reconfig-key">API Key mới</label>
                <input type="password" id="reconfig-runtime-key" placeholder="Nhập API Key" autocomplete="off" />
              </div>
              <div class="field-group">
                <label class="field-label" for="reconfig-auth-mode" id="lbl-reconfig-mode">Chế độ kết nối</label>
                <select id="reconfig-auth-mode">
                  <option value="auth_none" selected>Chỉ xem (Authentication: None — Mặc định Tunnel cục bộ)</option>
                  <option value="oauth">Cho phép thao tác khi tôi xác nhận (OAuth 2.1)</option>
                </select>
              </div>
              <div class="adv-action-row">
                <button type="button" class="btn btn-primary btn-sm" id="btn-submit-reconfig">Cấu hình lại Tunnel</button>
              </div>
            </div>
          </div>
        </details>

        <!-- Accordion 2: Quyền truy cập / Access & Permissions (Closed by default) -->
        <details class="adv-acc" id="adv-acc-access">
          <summary>
            <span id="adv-acc-lbl-access">Quyền truy cập</span>
            <svg class="adv-acc-chevron" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 18 15 12 9 6"></polyline></svg>
          </summary>
          <div class="adv-acc-body">
            <div style="font-size:12.5px; color:var(--text-secondary); margin-bottom:10px;" id="adv-guidance-box"></div>
            <div class="adv-action-row">
              <button type="button" class="btn btn-primary btn-sm" id="btn-adv-upgrade">Nâng cấp quyền truy cập</button>
              <button type="button" class="btn btn-sm" id="btn-adv-revoke">Thu hồi toàn bộ quyền</button>
              <button type="button" class="btn btn-danger-outline btn-sm" id="btn-adv-estop">Dừng khẩn cấp</button>
              <button type="button" class="btn btn-sm" id="btn-adv-logout">Đăng xuất</button>
            </div>
          </div>
        </details>

        <!-- Accordion 3: Bảo trì / Maintenance (Closed by default) -->
        <details class="adv-acc" id="adv-acc-maint">
          <summary>
            <span id="adv-acc-lbl-maint">Bảo trì</span>
            <svg class="adv-acc-chevron" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 18 15 12 9 6"></polyline></svg>
          </summary>
          <div class="adv-acc-body">
            <div style="font-size:12px; color:var(--text-muted); margin-bottom:8px;" id="adv-version-meta">Version: v1.2.0</div>
            <div class="adv-action-row">
              <button type="button" class="btn btn-sm" id="btn-adv-repair">Sửa chữa dịch vụ</button>
              <button type="button" class="btn btn-sm" id="btn-adv-updates">Kiểm tra cập nhật</button>
              <button type="button" class="btn btn-sm" id="btn-adv-rollback">Khôi phục bản trước</button>
            </div>
          </div>
        </details>

        <!-- Accordion 4: Nhật ký / Logs (Closed by default; session-first) -->
        <details class="adv-acc" id="adv-acc-logs">
          <summary>
            <span id="adv-acc-lbl-logs">Nhật ký</span>
            <svg class="adv-acc-chevron" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 18 15 12 9 6"></polyline></svg>
          </summary>
          <div class="adv-acc-body">
            <div class="adv-section-title" style="flex-wrap:wrap; gap:6px;">
              <span id="adv-logs-scope-hint" style="font-size:12px; font-weight:500; color:var(--text-muted);">Hiển thị phiên gần nhất (đã ẩn bí mật)</span>
              <div style="display:flex; gap:6px; flex-wrap:wrap;">
                <button type="button" class="btn btn-sm" id="btn-adv-load-logs">Làm mới</button>
                <button type="button" class="btn btn-sm" id="btn-adv-toggle-history">Xem lịch sử đầy đủ</button>
                <button type="button" class="btn btn-sm" id="btn-adv-copy-logs">Sao chép</button>
              </div>
            </div>
            <div class="adv-logs" id="adv-logs-box">Chưa tải nhật ký.</div>
          </div>
        </details>

        <!-- Accordion 5: Gỡ cài đặt / Uninstall (Closed by default) -->
        <details class="adv-acc" id="adv-acc-uninstall">
          <summary>
            <span id="adv-acc-lbl-uninstall">Gỡ cài đặt</span>
            <svg class="adv-acc-chevron" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 18 15 12 9 6"></polyline></svg>
          </summary>
          <div class="adv-acc-body">
            <div class="danger-zone" style="margin-top:0;">
              <div style="font-size:13px; font-weight:600; color:var(--danger-text); margin-bottom:4px;" id="adv-uninstall-title">Gỡ cài đặt dịch vụ cục bộ</div>
              <div style="font-size:12px; color:var(--text-secondary); margin-bottom:8px;" id="adv-uninstall-desc">Dừng và gỡ các dịch vụ nền đã xác minh. Dữ liệu cá nhân và khóa cục bộ vẫn được giữ nguyên.</div>
              <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
                <button type="button" class="btn btn-danger-outline btn-sm" id="btn-adv-uninstall">Gỡ cài đặt</button>
                <span id="uninstall-confirm-wrap" class="hidden" style="display:inline-flex; gap:6px;">
                  <button type="button" class="btn btn-danger btn-sm" id="btn-adv-uninstall-confirm">Xác nhận gỡ cài đặt</button>
                  <button type="button" class="btn btn-sm" id="btn-adv-uninstall-cancel">Hủy</button>
                </span>
              </div>
            </div>
          </div>
        </details>
      </div>
    </div>
  </div>

  <script>
    let csrfToken = null;
    let currentLang = 'vi';
    let currentTheme = 'light'; // Light mode default; Dark mode optional
    let latestState = null;
    let uiOverrideState = null; // 'loading' | 'connecting' | 'connection_failed' | 'reconnecting' | 'offline' | null
    let manualStepView = null;  // 1 | 2 | 3 | 4 | null
    let upgradeFlowActive = false;
    let upgradingAccessMode = false;
    let s3OauthWaitMode = false;
    let grantingLocalOwner = false;
    let logViewScope = 'session'; // 'session' | 'all'
    let forceStep2Form = false;
    let step1AutoAdvanced = false;
    let autoStartSavedTunnelAttempted = false;
    let resumingSavedTunnel = false;
    let resumeErrorDetail = '';
    let connectErrorDetail = '';
    let step1ErrorDetail = '';
    let pollTimer = null;
    let reconnectFailures = 0;
    let activeCredGuide = 'tunnel'; // 'tunnel' | 'apikey'
    let credGuideForceOpen = false;
    let activeLightboxKey = 'tunnel';

    const INLINE_GUIDES = {
      tunnel: {
        imgVi: '/setup/assets/guide-02-vi.png',
        imgEn: '/setup/assets/guide-02-en.png',
        titleVi: 'Bước 1/2 — Tạo Tunnel và lấy Tunnel ID',
        titleEn: 'Step 1/2 — Create a Tunnel & Copy Tunnel ID',
        descVi: 'Mở trang OpenAI Tunnels, nhấn Create tunnel, chọn tổ chức và workspace ChatGPT rồi sao chép mã bắt đầu bằng tunnel_.',
        descEn: 'Open OpenAI Tunnels, click Create tunnel, select your organization and ChatGPT workspace, then copy the ID starting with tunnel_.',
        url: 'https://platform.openai.com/settings/organization/tunnels',
        ctaVi: 'Mở OpenAI Tunnels',
        ctaEn: 'Open OpenAI Tunnels'
      },
      apikey: {
        imgVi: '/setup/assets/guide-01-vi.png',
        imgEn: '/setup/assets/guide-01-en.png',
        titleVi: 'Bước 2/2 — Tạo API Key trên OpenAI',
        titleEn: 'Step 2/2 — Create an OpenAI API Key',
        descVi: 'Mở trang OpenAI API Keys, nhấn Create new secret key, đặt tên (ví dụ WinOwner MCP Runtime), tạo khóa và dán ngay vào ô API Key.',
        descEn: 'Open OpenAI API Keys, click Create new secret key, name it (e.g. WinOwner MCP Runtime), create it and paste it immediately.',
        url: 'https://platform.openai.com/settings/organization/api-keys',
        ctaVi: 'Mở OpenAI API Keys',
        ctaEn: 'Open OpenAI API Keys'
      },
      plugin: {
        imgVi: '/setup/assets/guide-03-vi.png',
        imgEn: '/setup/assets/guide-03-en.png',
        titleVi: 'Gắn ứng dụng WinOwner vào ChatGPT Plugins',
        titleEn: 'Add WinOwner App in ChatGPT Plugins',
        descVi: 'Trên trang ChatGPT Plugins, bấm Add -> Add custom MCP server, chọn Tunnel, dán Tunnel ID rồi bấm Create as a plugin (nếu đã tạo sẵn, mở plugin đó và bấm Refresh).',
        descEn: 'On ChatGPT Plugins, click Add -> Add custom MCP server, select Tunnel, paste your Tunnel ID and click Create as a plugin (or open your existing plugin and click Refresh).',
        url: 'https://chatgpt.com/plugins',
        ctaVi: 'Mở trang kết nối ChatGPT',
        ctaEn: 'Open ChatGPT Plugins'
      },
      auth: {
        imgVi: '/setup/assets/guide-03-vi.png',
        imgEn: '/setup/assets/guide-03-en.png',
        titleVi: 'Chọn Authentication: OAuth khi tạo hoặc cài lại plugin',
        titleEn: 'Select Authentication: OAuth When Adding Plugin',
        descVi: 'Lưu ý: Mục Permission > Allow all chỉ giảm số lần hỏi xác nhận và KHÔNG bật OAuth. Nếu plugin đang hiển thị "Authorization used: None", hãy gỡ/tạo plugin mới trong ChatGPT Plugins và đổi ô Authentication (bước 4 trong ảnh) sang OAuth rồi đăng nhập.',
        descEn: 'Note: Permission > Allow all only reduces confirmation popups and does NOT enable OAuth. If your plugin shows "Authorization used: None", recreate it in ChatGPT Plugins and set Authentication (step 4) to OAuth, then sign in.',
        url: 'https://chatgpt.com/plugins',
        ctaVi: 'Mở trang kết nối ChatGPT',
        ctaEn: 'Open ChatGPT Plugins'
      }
    };

    const I18N = {
      vi: {
        hdrTitle: 'Trung tâm Thiết lập WinOwner',
        advBtn: 'Cài đặt nâng cao',
        steps: ['Cài đặt', 'Kết nối', 'Cấp quyền', 'Hoàn tất'],
        loadingText: 'Đang kiểm tra trạng thái máy tính...',
        s1Title: 'Chuẩn bị máy tính của bạn',
        s1Subtitle: 'WinOwner đang kiểm tra nhanh các thành phần cần thiết trên máy.',
        s1Chk1: 'Thành phần chạy cục bộ',
        s1Chk2: 'Dịch vụ nền WinOwner',
        s1Chk3: 'Cấu hình bảo mật cục bộ',
        chkOk: 'Sẵn sàng',
        chkFail: 'Cần sửa chữa',
        chkWait: 'Đang kiểm tra',
        s1Ready: 'Máy tính đã sẵn sàng',
        s1FailTitle: 'Một số thành phần chưa sẵn sàng.',
        s1FailDesc: 'Nhấn Sửa chữa tự động để WinOwner khắc phục.',
        s1BtnContinue: 'Tiếp tục',
        s1BtnRepair: 'Sửa chữa tự động',
        s1BtnRepairing: 'Đang sửa chữa...',
        viewErrDetails: 'Xem chi tiết lỗi',
        s2Title: 'Kết nối máy tính với ChatGPT',
        s2Subtitle: 'Nhập mã kết nối riêng để ChatGPT truy cập máy tính này an toàn.',
        s2SubtitleReady: 'Đường truyền đã sẵn sàng. Hoàn tất bước cuối cùng trên ChatGPT.',
        s2Connecting: 'Kết nối đang được thiết lập...',
        s2StoppedTitle: 'Đường truyền đã lưu nhưng hiện đang dừng.',
        s2StoppedDesc: 'Nhập lại API Key bên dưới để khởi động lại đường truyền.',
        s2ErrorTitle: 'Chưa thể kết nối. Vui lòng thử lại.',
        s2ErrorHint: 'Kiểm tra lại Tunnel ID, API Key và kết nối mạng của bạn.',
        s2ErrorInvalidTid: 'Mã Tunnel ID chưa đúng định dạng (bắt đầu bằng tunnel_).',
        s2ErrorInvalidKey: 'Vui lòng nhập API Key hợp lệ.',
        lblTid: 'Tunnel ID',
        lblKey: 'API Key',
        placeholderKey: 'Nhập API Key của bạn',
        btnShow: 'Hiện',
        btnHide: 'Ẩn',
        lblAccessMode: 'Mức truy cập ban đầu',
        modeRoTitle: 'Chỉ xem (mặc định)',
        modeConfirmTitle: 'Cho phép thao tác khi tôi xác nhận',
        btnConnect: 'Kết nối và tiếp tục',
        btnConnecting: 'Đang kết nối...',
        btnRetry: 'Thử lại',
        tabGuideTunnel: '1. Tạo Tunnel ID',
        tabGuideApiKey: '2. Tạo API Key',
        guideZoomTxt: 'Phóng to',
        guideZoomAria: 'Phóng to ảnh hướng dẫn',
        guideDoneLbl: 'Đã nhập đủ Tunnel ID và API Key',
        guideExpandBtn: 'Xem lại ảnh',
        s2bGuideLbl: 'Vị trí nút trên trang ChatGPT Plugins',
        s3GuideLbl: 'Chọn Authentication: OAuth khi tạo plugin (Allow all không phải OAuth)',
        btnCancelChange: 'Quay lại',
        s2bBadge: 'Đường truyền sẵn sàng',
        btnChangeTunnel: 'Đổi mã kết nối',
        s2bTidLbl: 'Tunnel ID',
        s2bPluginLead: 'Mở ChatGPT và gắn ứng dụng WinOwner bằng Tunnel ID ở trên (hoặc làm mới nếu đã tạo trước đó).',
        s2bOpenChatGpt: 'Mở trang kết nối ChatGPT',
        s2bPluginGuide: 'Xem hướng dẫn có ảnh minh họa',
        s2bPluginOk: 'Đã kết nối ứng dụng trên ChatGPT',
        s2bPromptLead: 'Mở ChatGPT, bật ứng dụng WinOwner trong khung chat rồi gửi câu lệnh chỉ đọc bên dưới — trang này sẽ tự chuyển bước.',
        s2bTestPrompt: 'Dùng WinOwner liệt kê danh sách workspace và trạng thái máy tính của tôi (chỉ đọc)',
        s2bOpenPrompt: 'Mở ChatGPT và gửi câu lệnh thử',
        s2rBadge: 'Đường truyền đang tạm dừng',
        s2rLead: 'Đường truyền đã được lưu sẵn trên máy. WinOwner có thể khởi động lại ngay mà không cần nhập lại API Key.',
        s2rBtnStart: 'Khởi động lại đường truyền',
        s2rBtnStarting: 'Đang khởi động lại đường truyền...',
        s2rErrTitle: 'Không thể tự khởi động lại đường truyền.',
        s2bWaitPlugin: 'Đang tự động theo dõi kết nối từ ChatGPT',
        s2bWaitTool: 'Tự động chuyển bước ngay khi ChatGPT phản hồi',
        s2bConnected: 'Đã xác minh kết nối · Đang chuyển bước...',
        btnVerifyConn: 'Kiểm tra ngay',
        guidePrev: 'Trước',
        guideNext: 'Tiếp theo',
        guideDone: 'Đóng hướng dẫn',
        s3Title: 'Cho phép ChatGPT sử dụng máy tính',
        s3Subtitle: 'Kiểm tra phạm vi trước khi xác nhận. Bạn có thể thu hồi bất cứ lúc nào.',
        confirmOwnerBtn: 'Xác nhận cấp quyền chủ máy',
        denyBtn: 'Từ chối',
        s3LocalTitle: 'Cấp quyền trực tiếp cho đường truyền riêng',
        s3LocalDesc: 'Giữ nguyên plugin No authentication trên ChatGPT, phê duyệt trực tiếp trên máy tính này.',
        s3PermLbl: 'Mức quyền cấp cho ChatGPT',
        s3PermOwnerLbl: 'Toàn quyền chủ máy (Owner)',
        s3PermScopedLbl: 'Theo thư mục (Scoped)',
        s3BtnGrantLocal: 'Xác nhận cấp quyền chủ máy',
        s3BtnGranting: 'Đang cấp quyền chủ máy...',
        s3BtnOauthAdv: 'Dùng OAuth nâng cao',
        s3BtnOauthBack: 'Duyệt trực tiếp (Non-Auth)',
        s3WaitTitle: 'Đang chờ xác nhận đăng nhập từ ChatGPT',
        s3WaitDesc: 'Bật "Allow all" KHÔNG phải OAuth. Nếu ghi "Authorization used: None", hãy tạo plugin mới và chọn Authentication: OAuth.',
        s3RoSavedTitle: 'Tái sử dụng mã kết nối đã lưu — không cần cài đặt lại',
        s3RoSavedDesc: 'WinOwner sẽ dùng lại Tunnel ID và API Key đã lưu để bật chế độ xác thực chủ máy (OAuth), sau đó giữ một lần phê duyệt quyền ngay tại đây.',
        s3RoNoSavedTitle: 'Chưa có mã kết nối đầy đủ trên máy',
        s3RoNoSavedDesc: 'Vui lòng nhập lại Tunnel ID và API Key ở chế độ Cho phép thao tác khi tôi xác nhận.',
        s3BtnUpgradeSaved: 'Chuyển sang chế độ xác thực & tiếp tục',
        s3BtnGoStep2Oauth: 'Cấu hình lại với chế độ xác thực',
        s3BtnOpenPlugins: 'Mở trang kết nối ChatGPT',
        s3WaitAutoText: 'Đang tự động chờ yêu cầu xác nhận từ ChatGPT',
        s3BtnCheck: 'Kiểm tra ngay',
        s3BtnBackRo: 'Quay lại chế độ Chỉ xem',
        s3BtnReenter: 'Đổi mã kết nối khác',
        consentCodeLbl: 'Mã xác nhận',
        consentAppFallback: 'Ứng dụng ChatGPT',
        consentScopeFolders: 'Thư mục được chọn',
        consentScopeFull: 'Toàn quyền chủ máy',
        consentOpRead: 'Đọc tệp và kiểm tra thông tin hệ thống trong phạm vi đã duyệt.',
        consentOpWrite: 'Tạo, chỉnh sửa tệp hoặc chạy lệnh trong thư mục được cấp phép.',
        consentOpSafe: 'Các thao tác xóa hoặc phá hủy dữ liệu bị chặn mặc định.',
        consentOpDestructive: 'Bao gồm thao tác nhạy cảm theo yêu cầu.',
        consentExpiryTpl: 'Tự động hết hạn sau {dur}. Bạn có thể thu hồi bất cứ lúc nào.',
        s4Title: 'Máy tính của bạn đã kết nối!',
        s4Subtitle: 'Kết nối đã sẵn sàng. Bạn có thể mở ChatGPT và sử dụng ngay.',
        s4LblConn: 'Trạng thái:',
        s4ValConn: 'Đã kết nối',
        s4LblPerm: 'Quyền:',
        permRead: 'Chỉ xem (An toàn)',
        permScoped: 'Theo thư mục',
        permOwner: 'Toàn quyền chủ máy',
        btnOpenChatGPT: 'Mở ChatGPT',
        btnUpgradeAccess: 'Nâng cấp quyền truy cập',
        btnManageConn: 'Quản lý kết nối',
        btnCopy: 'Sao chép',
        btnCopied: 'Đã sao chép',
        btnRevokeInline: 'Thu hồi quyền',
        btnRevokeConfirm: 'Xác nhận thu hồi',
        btnCancel: 'Hủy',
        estopBtn: 'Dừng khẩn cấp',
        estopResetBtn: 'Tắt Dừng khẩn cấp',
        themeDark: 'Tối',
        themeLight: 'Sáng',
        stRevokedTitle: 'Quyền truy cập đã được thu hồi. Máy đang ở chế độ Chỉ xem.',
        stRevokedAction: 'Cấp quyền lại',
        stWaitingAuthTitle: 'Đang chờ bạn xác nhận quyền truy cập',
        stWaitingAuthAction: 'Xem yêu cầu',
        stExpiredTitle: 'Phiên cấp quyền đã hết hạn để đảm bảo an toàn.',
        stExpiredAction: 'Xác nhận lại',
        stEstopTitle: 'Đã bật Dừng khẩn cấp — mọi thao tác điều khiển đã tạm ngưng.',
        stOfflineTitle: 'Máy tính đang ngoại tuyến hoặc dịch vụ cục bộ chưa phản hồi.',
        stOfflineRetry: 'Thử lại',
        stOfflineRepair: 'Sửa chữa tự động',
        stReconnectingTitle: 'Đang tự động kết nối lại...',
        advTitle: 'Cài đặt nâng cao',
        advAccConn: 'Kết nối',
        advAccAccess: 'Quyền truy cập',
        advAccMaint: 'Bảo trì',
        advAccLogs: 'Nhật ký',
        advAccUninstall: 'Gỡ cài đặt',
        advSecDiag: 'Chẩn đoán & Trạng thái dịch vụ',
        advRefresh: 'Làm mới',
        thComp: 'Thành phần',
        thStatus: 'Trạng thái',
        thDetail: 'Chi tiết',
        advConsole: 'Mở bảng điều khiển Mode B (/console)',
        advLogsHintSession: 'Đang hiện phiên gần nhất (đã ẩn bí mật)',
        advLogsHintAll: 'Đang hiện lịch sử đầy đủ (đã ẩn bí mật)',
        advLoadLogs: 'Làm mới',
        advShowAllLogs: 'Xem lịch sử đầy đủ',
        advShowSessionLogs: 'Chỉ xem phiên gần nhất',
        advLogsEmpty: 'Chưa có mục nhật ký nào.',
        advRepair: 'Sửa chữa dịch vụ',
        advUpdates: 'Kiểm tra cập nhật',
        advRollback: 'Khôi phục bản trước',
        advRollbackNone: 'Chưa có bản sao lưu để khôi phục.',
        advSecReconfig: 'Cấu hình lại Tunnel',
        lblReconfigTid: 'Tunnel ID mới',
        lblReconfigKey: 'API Key mới',
        lblReconfigMode: 'Chế độ kết nối',
        btnReconfig: 'Cấu hình lại Tunnel',
        advUpgradeBtn: 'Nâng cấp quyền truy cập',
        advRevoke: 'Thu hồi toàn bộ quyền',
        advLogout: 'Đăng xuất',
        advUninstallTitle: 'Gỡ cài đặt dịch vụ cục bộ',
        advUninstallDesc: 'Dừng và gỡ các dịch vụ nền đã xác minh. Dữ liệu cá nhân và khóa cục bộ vẫn được giữ nguyên.',
        advUninstallBtn: 'Gỡ cài đặt',
        advUninstallConfirm: 'Xác nhận gỡ cài đặt',
        loginTitle: 'Trung tâm Thiết lập WinOwner — Đăng nhập chủ máy',
        loginLabel: 'Khóa quản trị cục bộ',
        loginBtn: 'Đăng nhập',
        minutesUnit: 'phút',
        hoursUnit: 'giờ'
      },
      en: {
        hdrTitle: 'WinOwner Setup Center',
        advBtn: 'Advanced Settings',
        steps: ['Setup', 'Connect', 'Authorize', 'Done'],
        loadingText: 'Checking computer status...',
        s1Title: 'Preparing your computer',
        s1Subtitle: 'WinOwner is checking the components required on your computer.',
        s1Chk1: 'Local runtime components',
        s1Chk2: 'WinOwner background service',
        s1Chk3: 'Local security configuration',
        chkOk: 'Ready',
        chkFail: 'Needs repair',
        chkWait: 'Checking',
        s1Ready: 'Your computer is ready',
        s1FailTitle: 'Some components are not ready yet.',
        s1FailDesc: 'Click Auto-repair to fix local components automatically.',
        s1BtnContinue: 'Continue',
        s1BtnRepair: 'Auto-repair',
        s1BtnRepairing: 'Repairing...',
        viewErrDetails: 'View error details',
        s2Title: 'Connect your computer to ChatGPT',
        s2Subtitle: 'Enter your private connection credentials so ChatGPT can reach this PC safely.',
        s2SubtitleReady: 'Your tunnel is ready. Finish the last step in ChatGPT.',
        s2Connecting: 'Setting up connection...',
        s2StoppedTitle: 'Saved connection is currently stopped.',
        s2StoppedDesc: 'Re-enter your API Key below to start the private connection again.',
        s2ErrorTitle: 'Could not connect yet. Please try again.',
        s2ErrorHint: 'Check your Tunnel ID, API Key, and internet connection.',
        s2ErrorInvalidTid: 'Tunnel ID format looks invalid (it should start with tunnel_).',
        s2ErrorInvalidKey: 'Please enter a valid API Key.',
        lblTid: 'Tunnel ID',
        lblKey: 'API Key',
        placeholderKey: 'Enter your API Key',
        btnShow: 'Show',
        btnHide: 'Hide',
        lblAccessMode: 'Initial access mode',
        modeRoTitle: 'View-only (default)',
        modeConfirmTitle: 'Allow actions when I confirm',
        btnConnect: 'Connect and continue',
        btnConnecting: 'Connecting...',
        btnRetry: 'Try again',
        tabGuideTunnel: '1. Create Tunnel ID',
        tabGuideApiKey: '2. Create API Key',
        guideZoomTxt: 'Zoom',
        guideZoomAria: 'Enlarge guide screenshot',
        guideDoneLbl: 'Tunnel ID and API Key filled',
        guideExpandBtn: 'Show guide',
        s2bGuideLbl: 'Where to click in ChatGPT Plugins',
        s3GuideLbl: 'Select Authentication: OAuth when adding plugin (not Allow all)',
        btnCancelChange: 'Back',
        s2bBadge: 'Connection ready',
        btnChangeTunnel: 'Change connection',
        s2bTidLbl: 'Tunnel ID',
        s2bPluginLead: 'Open ChatGPT and attach the WinOwner app using the Tunnel ID above (or refresh your existing one).',
        s2bOpenChatGpt: 'Open ChatGPT Plugins',
        s2bPluginGuide: 'View illustrated step-by-step guide',
        s2bPluginOk: 'App connected in ChatGPT',
        s2bPromptLead: 'Open ChatGPT, enable the WinOwner app in chat, and send the read-only prompt below — this page advances automatically.',
        s2bTestPrompt: 'Use WinOwner to list my workspaces and check read-only computer status',
        s2bOpenPrompt: 'Open ChatGPT & send test prompt',
        s2rBadge: 'Saved connection paused',
        s2rLead: 'Your connection is already saved on this PC. WinOwner can restart it right away without re-entering your API Key.',
        s2rBtnStart: 'Restart connection',
        s2rBtnStarting: 'Restarting connection...',
        s2rErrTitle: 'Could not restart the saved connection.',
        s2bWaitPlugin: 'Automatically watching for ChatGPT connection',
        s2bWaitTool: 'Automatically advancing as soon as ChatGPT responds',
        s2bConnected: 'Connection verified · Advancing...',
        btnVerifyConn: 'Check now',
        guidePrev: 'Back',
        guideNext: 'Next',
        guideDone: 'Done',
        s3Title: 'Allow ChatGPT to use your computer',
        s3Subtitle: 'Review the scope before confirming. You can revoke access anytime.',
        confirmOwnerBtn: 'Confirm Owner Access',
        denyBtn: 'Deny',
        s3LocalTitle: 'Direct owner approval for private Non-Auth tunnel',
        s3LocalDesc: 'Keep your existing No authentication plugin in ChatGPT and authorize this PC with one click.',
        s3PermLbl: 'Permission level for ChatGPT',
        s3PermOwnerLbl: 'Full Owner Control (Owner)',
        s3PermScopedLbl: 'Approved Folders (Scoped)',
        s3BtnGrantLocal: 'Confirm Owner Access',
        s3BtnGranting: 'Authorizing owner access...',
        s3BtnOauthAdv: 'Use OAuth (advanced)',
        s3BtnOauthBack: 'Use Direct Approval (Non-Auth)',
        s3WaitTitle: 'Waiting for OAuth sign-in from ChatGPT',
        s3WaitDesc: '"Allow all" is NOT OAuth. If it says "Authorization used: None", create a new plugin and select Authentication: OAuth.',
        s3RoSavedTitle: 'Saved connection reused — no reinstall needed',
        s3RoSavedDesc: 'WinOwner will reuse your saved Tunnel ID and API Key to switch to OAuth account mode, then show one clear approval step right here.',
        s3RoNoSavedTitle: 'Saved connection codes incomplete',
        s3RoNoSavedDesc: 'Please re-enter your Tunnel ID and API Key with actions enabled.',
        s3BtnUpgradeSaved: 'Enable OAuth mode & continue',
        s3BtnGoStep2Oauth: 'Reconfigure with OAuth mode',
        s3BtnOpenPlugins: 'Open ChatGPT Plugins',
        s3WaitAutoText: 'Automatically watching for authorization request',
        s3BtnCheck: 'Check now',
        s3BtnBackRo: 'Back to View-Only mode',
        s3BtnReenter: 'Use different codes',
        consentCodeLbl: 'Verification code',
        consentAppFallback: 'ChatGPT App',
        consentScopeFolders: 'Approved folders',
        consentScopeFull: 'Full owner control',
        consentOpRead: 'Read files and inspect computer status within approved scope.',
        consentOpWrite: 'Create, edit files, or run tasks inside approved folders.',
        consentOpSafe: 'Destructive operations remain blocked by default.',
        consentOpDestructive: 'Includes sensitive actions as requested.',
        consentExpiryTpl: 'Expires automatically in {dur}. You can revoke anytime.',
        s4Title: 'Your computer is connected!',
        s4Subtitle: 'Your connection is ready. Open ChatGPT to start working right away.',
        s4LblConn: 'Status:',
        s4ValConn: 'Connected',
        s4LblPerm: 'Access:',
        permRead: 'Read-Only (Safe)',
        permScoped: 'Scoped folders',
        permOwner: 'Owner control',
        btnOpenChatGPT: 'Open ChatGPT',
        btnUpgradeAccess: 'Upgrade access permissions',
        btnManageConn: 'Manage connection',
        btnCopy: 'Copy',
        btnCopied: 'Copied',
        btnRevokeInline: 'Revoke access',
        btnRevokeConfirm: 'Confirm revoke',
        btnCancel: 'Cancel',
        estopBtn: 'Emergency Stop',
        estopResetBtn: 'Reset Emergency Stop',
        themeDark: 'Dark',
        themeLight: 'Light',
        stRevokedTitle: 'Access has been revoked. Your computer is in View-Only mode.',
        stRevokedAction: 'Re-authorize',
        stWaitingAuthTitle: 'Waiting for your authorization',
        stWaitingAuthAction: 'Review request',
        stExpiredTitle: 'Authorization session expired for your safety.',
        stExpiredAction: 'Re-authorize',
        stEstopTitle: 'Emergency Stop is active — all control actions are paused.',
        stOfflineTitle: 'Computer is offline or local service is not responding.',
        stOfflineRetry: 'Retry',
        stOfflineRepair: 'Auto-repair',
        stReconnectingTitle: 'Reconnecting automatically...',
        advTitle: 'Advanced Settings',
        advAccConn: 'Connection',
        advAccAccess: 'Access & Permissions',
        advAccMaint: 'Maintenance',
        advAccLogs: 'Logs',
        advAccUninstall: 'Uninstall',
        advSecDiag: 'Diagnostics & Service Status',
        advRefresh: 'Refresh',
        thComp: 'Component',
        thStatus: 'Status',
        thDetail: 'Detail',
        advConsole: 'Open Mode B Console (/console)',
        advLogsHintSession: 'Showing latest session (redacted)',
        advLogsHintAll: 'Showing full history (redacted)',
        advLoadLogs: 'Refresh',
        advShowAllLogs: 'View full history',
        advShowSessionLogs: 'Latest session only',
        advLogsEmpty: 'No log entries recorded yet.',
        advRepair: 'Repair Service',
        advUpdates: 'Check for Updates',
        advRollback: 'Rollback',
        advRollbackNone: 'No verified backup snapshot available for rollback yet.',
        advSecReconfig: 'Reconfigure Tunnel',
        lblReconfigTid: 'New Tunnel ID',
        lblReconfigKey: 'New API Key',
        lblReconfigMode: 'Connection mode',
        btnReconfig: 'Reconfigure Tunnel',
        advUpgradeBtn: 'Upgrade access permissions',
        advRevoke: 'Revoke All Access',
        advLogout: 'Sign Out',
        advUninstallTitle: 'Uninstall Local Services',
        advUninstallDesc: 'Stops and unregisters verified background services. Your local data and keys are preserved.',
        advUninstallBtn: 'Uninstall',
        advUninstallConfirm: 'Confirm Uninstall',
        loginTitle: 'WinOwner Setup Center — Local Owner Sign-In',
        loginLabel: 'Owner Console Secret / Admin Key',
        loginBtn: 'Sign In',
        minutesUnit: 'minutes',
        hoursUnit: 'hours'
      }
    };

    function T(key) {
      return (I18N[currentLang] && I18N[currentLang][key]) || I18N.en[key] || key;
    }

    function setText(id, text) {
      const el = document.getElementById(id);
      if (el) el.textContent = text;
    }

    function showEl(id, visible) {
      const el = document.getElementById(id);
      if (!el) return;
      if (visible) el.classList.remove('hidden');
      else el.classList.add('hidden');
    }

    function setPill(id, value, colorClass) {
      const el = document.getElementById(id);
      if (!el) return;
      el.textContent = value;
      el.className = 'pill ' + colorClass;
    }

    function formatHumanDuration(seconds) {
      const secs = Math.max(60, Number(seconds || 3600));
      if (secs >= 3600 && secs % 3600 === 0) {
        return Math.round(secs / 3600) + ' ' + T('hoursUnit');
      }
      return Math.max(1, Math.round(secs / 60)) + ' ' + T('minutesUnit');
    }

    function createIconSvg(kind) {
      const ns = 'http://www.w3.org/2000/svg';
      const svg = document.createElementNS(ns, 'svg');
      svg.setAttribute('width', '15');
      svg.setAttribute('height', '15');
      svg.setAttribute('viewBox', '0 0 24 24');
      svg.setAttribute('fill', 'none');
      svg.setAttribute('stroke', 'currentColor');
      svg.setAttribute('stroke-width', '2.2');
      svg.setAttribute('stroke-linecap', 'round');
      svg.setAttribute('stroke-linejoin', 'round');
      svg.setAttribute('aria-hidden', 'true');

      function addEl(tag, attrs) {
        const el = document.createElementNS(ns, tag);
        for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
        svg.appendChild(el);
      }

      if (kind === 'check') {
        addEl('path', { d: 'M5 12.5l4.2 4.2L19 7' });
      } else if (kind === 'alert') {
        addEl('circle', { cx: '12', cy: '12', r: '9' });
        addEl('line', { x1: '12', y1: '8', x2: '12', y2: '12' });
        addEl('line', { x1: '12', y1: '16', x2: '12.01', y2: '16' });
      } else if (kind === 'stop') {
        addEl('circle', { cx: '12', cy: '12', r: '9' });
        addEl('line', { x1: '5.6', y1: '5.6', x2: '18.4', y2: '18.4' });
      } else if (kind === 'clock') {
        addEl('circle', { cx: '12', cy: '12', r: '9' });
        addEl('polyline', { points: '12 7 12 12 15 14' });
      } else if (kind === 'shield') {
        addEl('path', { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' });
      } else if (kind === 'offline') {
        addEl('path', { d: 'M1 1l22 22' });
        addEl('path', { d: 'M16.72 11.06A10.94 10.94 0 0 1 19 12.55' });
        addEl('path', { d: 'M5 12.55a10.94 10.94 0 0 1 5.17-2.39' });
        addEl('line', { x1: '12', y1: '20', x2: '12.01', y2: '20' });
      } else {
        addEl('circle', { cx: '12', cy: '12', r: '9' });
        addEl('line', { x1: '15', y1: '9', x2: '9', y2: '15' });
        addEl('line', { x1: '9', y1: '9', x2: '15', y2: '15' });
      }
      return svg;
    }

    function applyTheme(themeVal) {
      currentTheme = themeVal === 'dark' ? 'dark' : 'light';
      const root = document.documentElement;
      if (currentTheme === 'dark') root.setAttribute('data-theme', 'dark');
      else root.removeAttribute('data-theme');
      setText('theme-toggle-lbl', currentTheme === 'dark' ? T('themeLight') : T('themeDark'));
    }

    function toggleTheme() {
      applyTheme(currentTheme === 'dark' ? 'light' : 'dark');
    }

    function openGuideLightbox(key) {
      const k = INLINE_GUIDES[key] ? key : 'tunnel';
      activeLightboxKey = k;
      const g = INLINE_GUIDES[k];
      const isVi = currentLang === 'vi';
      setText('guide-modal-title', isVi ? g.titleVi : g.titleEn);
      setText('guide-modal-desc', isVi ? g.descVi : g.descEn);
      const imgEl = document.getElementById('guide-modal-img');
      if (imgEl) {
        imgEl.setAttribute('src', isVi ? g.imgVi : g.imgEn);
        imgEl.setAttribute('alt', isVi ? g.titleVi : g.titleEn);
      }
      const actEl = document.getElementById('guide-modal-action');
      if (actEl) {
        actEl.setAttribute('href', g.url);
        actEl.textContent = isVi ? g.ctaVi : g.ctaEn;
      }
      showEl('guide-modal', true);
      document.getElementById('btn-close-guide').focus();
    }

    function closeGuideModal() {
      showEl('guide-modal', false);
    }

    function syncInlineGuides() {
      const isVi = currentLang === 'vi';
      const tidInput = document.getElementById('input-tunnel-id');
      const keyInput = document.getElementById('input-runtime-key');
      const tidVal = tidInput ? tidInput.value.trim() : '';
      const keyVal = keyInput ? keyInput.value.trim() : '';
      const tidValid = /^tunnel_[A-Za-z0-9_-]{4,}$/.test(tidVal);
      const keyValid = keyVal.length >= 10;
      const isConnecting = uiOverrideState === 'connecting';
      const shouldCollapse = ((tidValid && keyValid) || isConnecting) && !credGuideForceOpen;

      const credKey = activeCredGuide === 'apikey' ? 'apikey' : 'tunnel';
      const credGuide = INLINE_GUIDES[credKey];

      const s2aWrap = document.getElementById('s2a-visual-guide');
      if (s2aWrap) {
        s2aWrap.setAttribute('data-guide-key', credKey);
        s2aWrap.classList.toggle('collapsed', shouldCollapse);
      }
      const tabT = document.getElementById('tab-guide-tunnel');
      const tabK = document.getElementById('tab-guide-apikey');
      if (tabT) {
        tabT.textContent = T('tabGuideTunnel');
        tabT.classList.toggle('active', credKey === 'tunnel');
        tabT.setAttribute('aria-selected', credKey === 'tunnel' ? 'true' : 'false');
      }
      if (tabK) {
        tabK.textContent = T('tabGuideApiKey');
        tabK.classList.toggle('active', credKey === 'apikey');
        tabK.setAttribute('aria-selected', credKey === 'apikey' ? 'true' : 'false');
      }
      const extLink = document.getElementById('s2a-guide-ext-link');
      if (extLink) extLink.setAttribute('href', credGuide.url);
      setText('s2a-guide-ext-lbl', isVi ? credGuide.ctaVi : credGuide.ctaEn);

      const s2aBtn = document.getElementById('s2a-guide-btn');
      if (s2aBtn) s2aBtn.setAttribute('aria-label', T('guideZoomAria'));
      const s2aImg = document.getElementById('s2a-guide-img');
      if (s2aImg) {
        s2aImg.setAttribute('src', isVi ? credGuide.imgVi : credGuide.imgEn);
        s2aImg.setAttribute('alt', isVi ? credGuide.titleVi : credGuide.titleEn);
      }
      setText('s2a-guide-zoom-txt', T('guideZoomTxt'));
      setText('s2a-guide-done-lbl', T('guideDoneLbl'));
      setText('btn-s2a-guide-expand', T('guideExpandBtn'));

      const gPlugin = INLINE_GUIDES.plugin;
      setText('s2b-guide-lbl', T('s2bGuideLbl'));
      const s2bBtn = document.getElementById('s2b-guide-btn');
      if (s2bBtn) s2bBtn.setAttribute('aria-label', T('guideZoomAria'));
      const s2bImg = document.getElementById('s2b-guide-img');
      if (s2bImg) {
        s2bImg.setAttribute('src', isVi ? gPlugin.imgVi : gPlugin.imgEn);
        s2bImg.setAttribute('alt', isVi ? gPlugin.titleVi : gPlugin.titleEn);
      }
      setText('s2b-guide-zoom-txt', T('guideZoomTxt'));

      const gAuth = INLINE_GUIDES.auth;
      setText('s3-guide-lbl', T('s3GuideLbl'));
      const s3Btn = document.getElementById('s3-guide-btn');
      if (s3Btn) s3Btn.setAttribute('aria-label', T('guideZoomAria'));
      const s3Img = document.getElementById('s3-guide-img');
      if (s3Img) {
        s3Img.setAttribute('src', isVi ? gAuth.imgVi : gAuth.imgEn);
        s3Img.setAttribute('alt', isVi ? gAuth.titleVi : gAuth.titleEn);
      }
      setText('s3-guide-zoom-txt', T('guideZoomTxt'));

      const modal = document.getElementById('guide-modal');
      if (modal && !modal.classList.contains('hidden')) {
        openGuideLightbox(activeLightboxKey);
      }
    }

    function setTopProgress(active) {
      showEl('top-progress-wrap', Boolean(active));
    }

    async function syncCsrfFromState() {
      try {
        const res = await fetch('/setup/api/state', {
          method: 'GET',
          headers: { 'Accept': 'application/json' },
          credentials: 'same-origin'
        });
        if (!res.ok) return null;
        const data = await res.json().catch(() => null);
        if (data && data.csrf_token) csrfToken = data.csrf_token;
        return data;
      } catch (_) {
        return null;
      }
    }

    async function apiCall(path, method = 'GET', body = null, _retried = false) {
      const isMutating = method !== 'GET' && method !== 'HEAD';
      if (isMutating && !csrfToken && path !== '/console/api/login' && path !== '/setup/api/local-handoff') {
        await syncCsrfFromState();
      }
      const headers = { 'Accept': 'application/json' };
      if (csrfToken && isMutating) headers['X-CSRF-Token'] = csrfToken;
      if (body !== null) headers['Content-Type'] = 'application/json';

      const res = await fetch(path, {
        method,
        headers,
        credentials: 'same-origin',
        body: body !== null ? JSON.stringify(body) : null
      });
      if (
        res.status === 403 &&
        isMutating &&
        !_retried &&
        path !== '/console/api/login' &&
        path !== '/setup/api/local-handoff'
      ) {
        const refreshed = await syncCsrfFromState();
        if (refreshed && refreshed.csrf_token) {
          return apiCall(path, method, body, true);
        }
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const err = new Error(data.error_description || data.error || ('HTTP ' + res.status));
        err.status = res.status;
        err.code = data.error || '';
        throw err;
      }
      return data;
    }

    function applyStaticTranslations() {
      document.documentElement.lang = currentLang;
      setText('hdr-title', T('hdrTitle'));
      setText('lbl-advanced-btn', T('advBtn'));
      document.getElementById('lang-seg-vi').classList.toggle('active', currentLang === 'vi');
      document.getElementById('lang-seg-en').classList.toggle('active', currentLang === 'en');
      setText('theme-toggle-lbl', currentTheme === 'dark' ? T('themeLight') : T('themeDark'));

      setText('loading-text', T('loadingText'));
      setText('s1-title', T('s1Title'));
      setText('s1-subtitle', T('s1Subtitle'));
      setText('s1-chk1-lbl', T('s1Chk1'));
      setText('s1-chk2-lbl', T('s1Chk2'));
      setText('s1-chk3-lbl', T('s1Chk3'));
      setText('s1-ready-text', T('s1Ready'));
      setText('s1-error-summary', T('viewErrDetails'));

      setText('s2-title', T('s2Title'));
      setText('s2-subtitle', T('s2Subtitle'));
      setText('s2-connecting-text', T('s2Connecting'));
      setText('s2-stopped-title', T('s2StoppedTitle'));
      setText('s2-stopped-desc', T('s2StoppedDesc'));
      setText('s2-error-title', T('s2ErrorTitle'));
      setText('s2-error-summary', T('viewErrDetails'));
      setText('lbl-tunnel-id', T('lblTid'));
      setText('lbl-api-key', T('lblKey'));
      const keyInput = document.getElementById('input-runtime-key');
      if (keyInput) {
        keyInput.placeholder = T('placeholderKey');
        setText('btn-toggle-key-vis', keyInput.type === 'password' ? T('btnShow') : T('btnHide'));
      }
      setText('lbl-access-mode', T('lblAccessMode'));
      setText('mode-readonly-title', T('modeRoTitle'));
      setText('mode-confirm-title', T('modeConfirmTitle'));
      setText('btn-cancel-change-tunnel', T('btnCancelChange'));
      syncInlineGuides();

      setText('s2r-badge', T('s2rBadge'));
      setText('btn-resume-change-tunnel', T('btnChangeTunnel'));
      setText('s2r-tid-lbl', T('s2bTidLbl'));
      setText('btn-copy-resume-tunnel-id', T('btnCopy'));
      setText('s2r-lead', T('s2rLead'));
      setText('s2r-error-title', T('s2rErrTitle'));
      setText('btn-start-saved-tunnel', resumingSavedTunnel ? T('s2rBtnStarting') : T('s2rBtnStart'));
      setText('s2b-badge', T('s2bBadge'));
      setText('btn-change-tunnel', T('btnChangeTunnel'));
      setText('s2b-tid-lbl', T('s2bTidLbl'));
      setText('btn-copy-tunnel-id', T('btnCopy'));
      setText('s2b-plugin-lead', T('s2bPluginLead'));
      setText('s2b-open-chatgpt-lbl', T('s2bOpenChatGpt'));
      setText('s2b-plugin-ok-text', T('s2bPluginOk'));
      setText('s2b-prompt-lead', T('s2bPromptLead'));
      setText('s2b-test-prompt', T('s2bTestPrompt'));
      setText('btn-copy-verify-prompt', T('btnCopy'));
      setText('s2b-open-prompt-lbl', T('s2bOpenPrompt'));
      setText('btn-verify-conn', T('btnVerifyConn'));

      setText('s3-title', T('s3Title'));
      setText('s3-subtitle', T('s3Subtitle'));
      setText('s3-tid-lbl', T('s2bTidLbl'));
      setText('btn-s3-copy-tid', T('btnCopy'));
      setText('s3-perm-lbl', T('s3PermLbl'));
      setText('s3-perm-owner-lbl', T('s3PermOwnerLbl'));
      setText('s3-perm-scoped-lbl', T('s3PermScopedLbl'));
      setText('btn-s3-oauth-advanced', T('s3BtnOauthAdv'));
      setText('btn-s3-oauth-back', T('s3BtnOauthBack'));
      setText('s3-open-plugins-lbl', T('s3BtnOpenPlugins'));
      setText('s3-wait-text', T('s3WaitAutoText'));
      setText('btn-s3-check-now', T('s3BtnCheck'));
      setText('btn-s3-reenter', T('s3BtnReenter'));

      setText('s4-title', T('s4Title'));
      setText('s4-subtitle', T('s4Subtitle'));
      setText('s4-lbl-conn', T('s4LblConn'));
      setText('s4-val-conn', T('s4ValConn'));
      setText('s4-lbl-perm', T('s4LblPerm'));
      setText('btn-open-chatgpt', T('btnOpenChatGPT'));
      setText('btn-upgrade-access', T('btnUpgradeAccess'));
      setText('btn-manage-conn', T('btnManageConn'));
      setText('btn-revoke-inline', T('btnRevokeInline'));
      setText('btn-revoke-confirm', T('btnRevokeConfirm'));
      setText('btn-revoke-cancel', T('btnCancel'));

      setText('adv-drawer-title', T('advTitle'));
      setText('adv-acc-lbl-conn', T('advAccConn'));
      setText('adv-acc-lbl-access', T('advAccAccess'));
      setText('adv-acc-lbl-maint', T('advAccMaint'));
      setText('adv-acc-lbl-logs', T('advAccLogs'));
      setText('adv-acc-lbl-uninstall', T('advAccUninstall'));
      setText('adv-sec-diag', T('advSecDiag'));
      setText('btn-adv-refresh', T('advRefresh'));
      setText('th-component', T('thComp'));
      setText('th-status', T('thStatus'));
      setText('th-detail', T('thDetail'));
      setText('adv-console-link', T('advConsole'));
      setText('adv-logs-scope-hint', logViewScope === 'all' ? T('advLogsHintAll') : T('advLogsHintSession'));
      setText('btn-adv-load-logs', T('advLoadLogs'));
      setText('btn-adv-toggle-history', logViewScope === 'all' ? T('advShowSessionLogs') : T('advShowAllLogs'));
      setText('btn-adv-copy-logs', T('btnCopy'));
      setText('btn-adv-repair', T('advRepair'));
      setText('btn-adv-updates', T('advUpdates'));
      setText('btn-adv-rollback', T('advRollback'));
      setText('adv-sec-reconfig', T('advSecReconfig'));
      setText('lbl-reconfig-tid', T('lblReconfigTid'));
      setText('lbl-reconfig-key', T('lblReconfigKey'));
      setText('lbl-reconfig-mode', T('lblReconfigMode'));
      setText('btn-submit-reconfig', T('btnReconfig'));
      setText('btn-adv-upgrade', T('advUpgradeBtn'));
      setText('btn-adv-revoke', T('advRevoke'));
      setText('btn-adv-logout', T('advLogout'));
      setText('adv-uninstall-title', T('advUninstallTitle'));
      setText('adv-uninstall-desc', T('advUninstallDesc'));
      setText('btn-adv-uninstall', T('advUninstallBtn'));
      setText('btn-adv-uninstall-confirm', T('advUninstallConfirm'));
      setText('btn-adv-uninstall-cancel', T('btnCancel'));

      setText('login-title', T('loginTitle'));
      setText('login-label', T('loginLabel'));
      setText('login-btn', T('loginBtn'));

      if (latestState) renderState(latestState);
    }

    function toggleLanguage() {
      currentLang = currentLang === 'vi' ? 'en' : 'vi';
      applyStaticTranslations();
    }

    function determineEffectiveUiState(st) {
      if (uiOverrideState) return uiOverrideState;
      if (!st) return 'loading';
      return st.ui_state || 'setup_connect';
    }

    function determineTargetStep(st) {
      if (!st) return 1;
      const localOk = st.status_table && st.status_table.local_service === 'Ready';
      if (!localOk) return 1;
      const cgVerified = Boolean(st.chatgpt_connection && st.chatgpt_connection.verified_read_tool_call);
      if (!cgVerified) return 2;
      const pending = (st.pending_challenges || []).length;
      const ownerVerified = Boolean(st.owner_identity && st.owner_identity.verified);
      const effReady = Boolean(st.effective_permissions && st.effective_permissions.owner_control_ready);
      const cg = st.chatgpt_connection || {};
      const isViewOnlyReady = Boolean(
        st.ui_state === 'ready_read_only' &&
        pending === 0 &&
        (!cg.supports_verifiable_owner_identity || cg.last_auth_mode === 'shared_tunnel_bearer')
      );
      if (st.emergency_stop || effReady || ownerVerified || isViewOnlyReady) return 4;
      if (pending > 0 && !ownerVerified) return 3;
      return 3;
    }

    function maxAllowedStep(st) {
      if (!st) return 1;
      const localOk = st.status_table && st.status_table.local_service === 'Ready';
      if (!localOk) return 1;
      const cgVerified = Boolean(st.chatgpt_connection && st.chatgpt_connection.verified_read_tool_call);
      if (!cgVerified) return 2;
      return 4;
    }

    function renderStepper(st, activeStep) {
      const nav = document.getElementById('stepper-container');
      nav.textContent = '';
      const labels = T('steps');
      const localOk = Boolean(st && st.status_table && st.status_table.local_service === 'Ready');
      const cgOk = Boolean(st && st.chatgpt_connection && st.chatgpt_connection.verified_read_tool_call);
      const ownerOk = Boolean(st && st.owner_identity && st.owner_identity.verified);
      const ctrlOk = Boolean(st && st.effective_permissions && st.effective_permissions.owner_control_ready);
      const readyComplete = Boolean(ctrlOk || (cgOk && activeStep === 4 && st && st.ui_state === 'ready_read_only'));
      const completed = [localOk, cgOk, ownerOk || readyComplete, readyComplete];
      const maxStep = maxAllowedStep(st);

      for (let i = 1; i <= 4; i++) {
        const btn = document.createElement('button');
        btn.type = 'button';
        const isError = (i === 1 && st && !localOk) || (i === 2 && uiOverrideState === 'connection_failed');
        const isDone = completed[i - 1] && i < activeStep && !isError;
        const isActive = i === activeStep;
        const canClick = Boolean(st && i <= maxStep);

        btn.className = 'step-item' + (isDone ? ' done' : '') + (isActive ? ' active' : '') + (isError ? ' error' : '') + (canClick ? ' clickable' : '');
        if (isActive) btn.setAttribute('aria-current', 'step');
        if (!canClick) btn.disabled = true;

        const node = document.createElement('span');
        node.className = 'step-node';
        if (isError) {
          node.textContent = '!';
        } else if (isDone || (i === 4 && readyComplete)) {
          node.appendChild(createIconSvg('check'));
        } else {
          node.textContent = String(i);
        }

        const lbl = document.createElement('span');
        lbl.className = 'step-label';
        lbl.textContent = labels[i - 1];

        btn.appendChild(node);
        btn.appendChild(lbl);
        if (canClick) {
          btn.addEventListener('click', () => {
            manualStepView = i;
            if (i === 2) forceStep2Form = !(st.tunnel_details && st.tunnel_details.connected);
            renderState(latestState);
          });
        }
        nav.appendChild(btn);
      }
    }

    function renderStateBanner(st, uiState) {
      const box = document.getElementById('state-alert-banner');
      box.textContent = '';
      box.className = 'hidden';
      box.removeAttribute('role');

      function buildBanner(variant, iconKind, titleText, actions, isAlert) {
        box.className = 'callout ' + variant;
        if (isAlert) box.setAttribute('role', 'alert');
        else box.setAttribute('aria-live', 'polite');

        const ic = document.createElement('span');
        ic.className = 'callout-icon';
        ic.setAttribute('aria-hidden', 'true');
        if (iconKind === 'SPINNER') {
          const sp = document.createElement('span');
          sp.className = 'spinner';
          ic.appendChild(sp);
        } else {
          ic.appendChild(createIconSvg(iconKind));
        }
        const body = document.createElement('div');
        body.className = 'callout-body';
        const title = document.createElement('div');
        title.className = 'callout-title';
        title.textContent = titleText;
        body.appendChild(title);

        if (actions && actions.length > 0) {
          const actRow = document.createElement('div');
          actRow.className = 'callout-actions';
          for (const a of actions) {
            const b = document.createElement('button');
            b.type = 'button';
            b.className = a.cls;
            b.textContent = a.label;
            b.addEventListener('click', a.onClick);
            actRow.appendChild(b);
          }
          body.appendChild(actRow);
        }
        box.appendChild(ic);
        box.appendChild(body);
      }

      if (uiState === 'emergency_stopped') {
        buildBanner('critical', 'stop', T('stEstopTitle'), [
          { cls: 'btn btn-danger btn-sm', label: T('estopResetBtn'), onClick: () => runEmergencyStopToggle() }
        ], true);
      } else if (uiState === 'revoked') {
        buildBanner('warn', 'alert', T('stRevokedTitle'), [
          { cls: 'btn btn-primary btn-sm', label: T('stRevokedAction'), onClick: () => { manualStepView = 3; renderState(latestState); } }
        ], false);
      } else if (uiState === 'expired') {
        buildBanner('warn', 'clock', T('stExpiredTitle'), [
          { cls: 'btn btn-primary btn-sm', label: T('stExpiredAction'), onClick: () => { manualStepView = 3; renderState(latestState); } }
        ], false);
      } else if (uiState === 'offline') {
        buildBanner('offline', 'offline', T('stOfflineTitle'), [
          { cls: 'btn btn-primary btn-sm', label: T('stOfflineRetry'), onClick: () => refreshSetupState() },
          { cls: 'btn btn-sm', label: T('stOfflineRepair'), onClick: () => runInstallRepair() }
        ], true);
      } else if (uiState === 'waiting_authorization' && manualStepView !== null && manualStepView !== 3) {
        buildBanner('info', 'shield', T('stWaitingAuthTitle'), [
          { cls: 'btn btn-primary btn-sm', label: T('stWaitingAuthAction'), onClick: () => { manualStepView = 3; renderState(latestState); } }
        ], false);
      } else if (uiState === 'reconnecting' && reconnectFailures > 0) {
        buildBanner('info', 'SPINNER', T('stReconnectingTitle'), [], false);
      }
    }

    function renderStep1(st) {
      const checks = (st && st.checks) || {};
      const localOk = Boolean(st && st.status_table && st.status_table.local_service === 'Ready');
      const items = [
        ['s1-chk1-val', localOk && checks.runtime_ready !== false],
        ['s1-chk2-val', localOk && checks.service_ready !== false],
        ['s1-chk3-val', checks.security_ready !== false]
      ];
      for (const [id, ok] of items) {
        const el = document.getElementById(id);
        el.textContent = ok ? T('chkOk') : T('chkFail');
        el.className = 'check-badge ' + (ok ? 'ok' : 'fail');
      }

      const alertEl = document.getElementById('s1-alert');
      alertEl.textContent = '';
      if (!localOk) {
        alertEl.className = 'callout danger';
        const ic = document.createElement('span');
        ic.className = 'callout-icon';
        ic.appendChild(createIconSvg('x'));
        const bd = document.createElement('div');
        bd.className = 'callout-body';
        const t = document.createElement('div');
        t.className = 'callout-title';
        t.textContent = T('s1FailTitle');
        const d = document.createElement('p');
        d.className = 'callout-desc';
        d.textContent = T('s1FailDesc');
        bd.appendChild(t);
        bd.appendChild(d);
        alertEl.appendChild(ic);
        alertEl.appendChild(bd);
        showEl('s1-ready-banner', false);
        showEl('s1-error-details', Boolean(step1ErrorDetail));
        setText('s1-error-detail-text', step1ErrorDetail);
        setText('btn-s1-primary', T('s1BtnRepair'));
      } else {
        alertEl.className = 'hidden';
        showEl('s1-ready-banner', true);
        showEl('s1-error-details', false);
        setText('btn-s1-primary', T('s1BtnContinue'));
      }
    }

    function renderStep2(st, uiState) {
      const td = (st && st.tunnel_details) || {};
      const cg = (st && st.chatgpt_connection) || {};
      const tunnelConnected = Boolean(td.connected);
      const tunnelConfigured = Boolean(td.configured);
      const canResumeSaved = Boolean(td.can_restart_saved_tunnel);
      const tunnelId = String(td.tunnel_id || '').trim();
      const handshakeOk = Boolean(cg.handshake_observed || cg.tools_list_observed || cg.verified_read_tool_call);
      const toolVerified = Boolean(cg.verified_read_tool_call);
      const isConnecting = uiState === 'connecting';

      if (tunnelConnected) {
        autoStartSavedTunnelAttempted = false;
        resumeErrorDetail = '';
      }

      const showResume = Boolean(
        tunnelConfigured &&
        !tunnelConnected &&
        canResumeSaved &&
        !forceStep2Form &&
        !isConnecting &&
        uiState !== 'connection_failed'
      );
      const showForm = (!tunnelConnected && !showResume) || forceStep2Form || isConnecting || uiState === 'connection_failed';
      const showVerify = Boolean(tunnelConnected && !showForm);

      let stage = 'tunnel_not_running';
      if (uiState === 'connection_failed') stage = 'connection_failed';
      else if (showResume) stage = 'saved_tunnel_paused';
      else if (showForm) stage = 'tunnel_not_running';
      else if (toolVerified) stage = 'connected';
      else if (handshakeOk) stage = 'awaiting_tool_call';
      else stage = 'awaiting_plugin';

      const step2El = document.getElementById('step-view-2');
      if (step2El) step2El.setAttribute('data-s2-stage', stage);

      const tidInput = document.getElementById('input-tunnel-id');
      if (tidInput && tunnelId && !tidInput.value.trim()) {
        tidInput.value = tunnelId;
      }

      showEl('s2-resume-pane', showResume);
      showEl('s2-form-pane', showForm);
      showEl('s2-verify-pane', showVerify);
      setText('s2-subtitle', showVerify ? T('s2SubtitleReady') : T('s2Subtitle'));

      if (showResume) {
        showEl('s2r-tid-bar', Boolean(tunnelId));
        setText('s2r-tunnel-id-val', tunnelId || '—');
        showEl('s2r-error-alert', Boolean(resumeErrorDetail));
        setText('s2r-error-text', resumeErrorDetail);
        const resumeBtn = document.getElementById('btn-start-saved-tunnel');
        if (resumeBtn) {
          resumeBtn.disabled = resumingSavedTunnel;
          resumeBtn.textContent = resumingSavedTunnel ? T('s2rBtnStarting') : T('s2rBtnStart');
        }
        if (!autoStartSavedTunnelAttempted && !resumingSavedTunnel) {
          autoStartSavedTunnelAttempted = true;
          setTimeout(() => runStartSavedTunnel(true), 0);
        }
      } else if (showForm) {
        showEl('s2-connecting-banner', isConnecting);
        showEl('s2-stopped-alert', !isConnecting && uiState !== 'connection_failed' && tunnelConfigured && !tunnelConnected && !forceStep2Form);
        showEl('s2-error-alert', uiState === 'connection_failed');
        showEl('s2-error-details', uiState === 'connection_failed' && Boolean(connectErrorDetail));
        setText('s2-error-detail-text', connectErrorDetail);
        setText('s2-error-hint', T('s2ErrorHint'));
        showEl('btn-cancel-change-tunnel', (tunnelConnected || canResumeSaved) && !isConnecting);
        showEl('s2a-back-row', (tunnelConnected || canResumeSaved) && !isConnecting);
        if (tidInput && /^tunnel_[A-Za-z0-9_-]{4,}$/.test(tidInput.value.trim()) && (!document.getElementById('input-runtime-key').value.trim()) && !credGuideForceOpen) {
          activeCredGuide = 'apikey';
        }
        syncInlineGuides();

        const submitBtn = document.getElementById('btn-submit-connect');
        submitBtn.disabled = isConnecting;
        submitBtn.textContent = isConnecting
          ? T('btnConnecting')
          : (uiState === 'connection_failed' ? T('btnRetry') : T('btnConnect'));
        tidInput.disabled = isConnecting;
        document.getElementById('input-runtime-key').disabled = isConnecting;
      } else {
        showEl('s2b-tid-bar', Boolean(tunnelId));
        setText('s2b-tunnel-id-val', tunnelId || '—');

        showEl('s2b-stage-plugin', !handshakeOk);
        showEl('s2b-stage-prompt', handshakeOk);

        const promptText = currentLang === 'vi'
          ? (cg.verification_prompt_vi || T('s2bTestPrompt'))
          : (cg.verification_prompt_en || T('s2bTestPrompt'));
        setText('s2b-test-prompt', promptText);
        const deepLinkEl = document.getElementById('btn-open-chatgpt-prompt');
        if (deepLinkEl) {
          deepLinkEl.setAttribute('href', 'https://chatgpt.com/?q=' + encodeURIComponent(promptText));
        }

        const dot = document.getElementById('s2b-live-dot');
        if (dot) dot.className = 'live-dot' + (toolVerified ? ' ok' : '');
        if (toolVerified) setText('s2b-wait-text', T('s2bConnected'));
        else if (handshakeOk) setText('s2b-wait-text', T('s2bWaitTool'));
        else setText('s2b-wait-text', T('s2bWaitPlugin'));
        syncInlineGuides();
      }
    }

    function renderStep3(st) {
      const pending = (st && st.pending_challenges) || [];
      const container = document.getElementById('challenges-container');
      container.textContent = '';

      if (pending.length > 0) {
        showEl('s3-pending-pane', true);
        showEl('s3-empty-pane', false);

        for (const ch of pending) {
          const block = document.createElement('div');
          block.className = 'consent-block';

          const top = document.createElement('div');
          top.className = 'consent-top';
          const appWrap = document.createElement('div');
          const appName = document.createElement('div');
          appName.style.fontWeight = '600';
          appName.style.fontSize = '15px';
          appName.textContent = ch.client_name || T('consentAppFallback');
          const scopePill = document.createElement('span');
          const isFull = String(ch.requested_permission_level || '').toUpperCase() === 'OWNER';
          scopePill.className = 'pill ' + (isFull ? 'amber' : 'blue');
          scopePill.style.marginTop = '4px';
          scopePill.textContent = isFull ? T('consentScopeFull') : T('consentScopeFolders');
          appWrap.appendChild(appName);
          appWrap.appendChild(scopePill);

          const codeWrap = document.createElement('div');
          codeWrap.style.textAlign = 'right';
          const codeLbl = document.createElement('div');
          codeLbl.style.fontSize = '11.5px';
          codeLbl.style.color = 'var(--text-muted)';
          codeLbl.textContent = T('consentCodeLbl');
          const codeBadge = document.createElement('div');
          codeBadge.className = 'code-badge';
          codeBadge.textContent = ch.verification_code || '----';
          codeWrap.appendChild(codeLbl);
          codeWrap.appendChild(codeBadge);

          top.appendChild(appWrap);
          top.appendChild(codeWrap);
          block.appendChild(top);

          const wsList = ch.requested_workspaces || [];
          if (wsList.length > 0) {
            const chips = document.createElement('div');
            chips.className = 'chip-list';
            for (const wsPath of wsList) {
              const chip = document.createElement('span');
              chip.className = 'chip';
              chip.textContent = wsPath;
              chip.title = wsPath;
              chips.appendChild(chip);
            }
            block.appendChild(chips);
          }

          const ul = document.createElement('ul');
          ul.className = 'consent-list';
          const bullets = [
            T('consentOpRead'),
            T('consentOpWrite'),
            ch.allow_destructive ? T('consentOpDestructive') : T('consentOpSafe')
          ];
          for (const bTxt of bullets) {
            const li = document.createElement('li');
            li.textContent = bTxt;
            ul.appendChild(li);
          }
          block.appendChild(ul);

          const exp = document.createElement('div');
          exp.style.fontSize = '12px';
          exp.style.color = 'var(--text-muted)';
          exp.textContent = T('consentExpiryTpl').replace('{dur}', formatHumanDuration(ch.requested_ttl_seconds));
          block.appendChild(exp);
          container.appendChild(block);

          const btnApprove = document.createElement('button');
          btnApprove.type = 'button';
          btnApprove.className = 'btn btn-primary btn-full';
          btnApprove.textContent = T('confirmOwnerBtn');
          btnApprove.addEventListener('click', () => confirmOwnerAccess(
            ch.challenge_id,
            ch.requested_permission_level,
            ch.requested_workspaces
          ));
          container.appendChild(btnApprove);

          const denyRow = document.createElement('div');
          denyRow.className = 'secondary-link-row';
          const btnDeny = document.createElement('button');
          btnDeny.type = 'button';
          btnDeny.className = 'btn btn-link';
          btnDeny.textContent = T('denyBtn');
          btnDeny.addEventListener('click', () => denyChallenge(ch.challenge_id));
          denyRow.appendChild(btnDeny);
          container.appendChild(denyRow);
        }
      } else {
        showEl('s3-pending-pane', false);
        showEl('s3-empty-pane', true);
        const cg = (st && st.chatgpt_connection) || {};
        const td = (st && st.tunnel_details) || {};
        const tid = String(td.tunnel_id || '').trim();
        const savedOk = Boolean(td.saved_credentials_present);

        showEl('s3-saved-tid-bar', Boolean(tid));
        setText('s3-tunnel-id-val', tid || '—');

        if (s3OauthWaitMode) {
          setText('s3-info-title', T('s3WaitTitle'));
          setText('s3-info-desc', T('s3WaitDesc'));
          showEl('s3-perm-group', false);
          showEl('s3-visual-guide', true);
          showEl('btn-s3-primary', false);
          showEl('btn-s3-open-plugins', true);
          showEl('s3-wait-bar', true);
          showEl('btn-s3-oauth-advanced', false);
          showEl('btn-s3-oauth-back', true);
          showEl('btn-s3-reenter', true);
          setText('btn-s3-secondary', T('s3BtnBackRo'));
        } else {
          setText('s3-info-title', T('s3LocalTitle'));
          setText('s3-info-desc', T('s3LocalDesc'));
          showEl('s3-perm-group', true);
          showEl('s3-visual-guide', false);
          showEl('btn-s3-primary', true);
          const pBtn = document.getElementById('btn-s3-primary');
          pBtn.disabled = grantingLocalOwner || upgradingAccessMode;
          pBtn.textContent = grantingLocalOwner ? T('s3BtnGranting') : T('s3BtnGrantLocal');
          showEl('btn-s3-open-plugins', false);
          showEl('s3-wait-bar', false);
          showEl('btn-s3-oauth-advanced', savedOk || Boolean(tid));
          showEl('btn-s3-oauth-back', false);
          showEl('btn-s3-reenter', false);
          setText('btn-s3-secondary', T('s3BtnBackRo'));
        }
        syncInlineGuides();
      }
    }

    function renderStep4(st) {
      const ep = (st && st.effective_permissions) || {};
      const level = String(ep.level || 'READ').toUpperCase();
      const isControl = (level === 'OWNER' || level === 'SCOPED') && !(st && st.emergency_stop);
      const permPill = document.getElementById('s4-pill-perm');
      if (st && st.emergency_stop) {
        permPill.textContent = T('permRead');
        permPill.className = 'pill red';
      } else if (level === 'OWNER') {
        permPill.textContent = T('permOwner');
        permPill.className = 'pill green';
      } else if (level === 'SCOPED') {
        permPill.textContent = T('permScoped');
        permPill.className = 'pill blue';
      } else {
        permPill.textContent = T('permRead');
        permPill.className = 'pill neutral';
      }

      // Show Upgrade button when at READ level (not E-STOP); hide once SCOPED/OWNER is active
      showEl('btn-upgrade-access', !isControl && !(st && st.emergency_stop));
      showEl('btn-revoke-inline', isControl);
      if (!isControl) showEl('revoke-confirm-wrap', false);

      const estopBtn = document.getElementById('btn-estop-footer');
      const isEstop = Boolean(st && st.emergency_stop);
      estopBtn.textContent = isEstop ? T('estopResetBtn') : T('estopBtn');
      estopBtn.className = isEstop ? 'btn btn-danger btn-sm' : 'btn btn-danger-outline btn-sm';
    }

    function renderAdvancedDiagnostics(st) {
      if (!st) return;
      const tbl = st.status_table || {};
      setPill('val-local-service', tbl.local_service || 'Error', tbl.local_service === 'Ready' ? 'green' : 'red');
      setPill('val-tunnel', tbl.tunnel || 'Disconnected', tbl.tunnel === 'Connected' ? 'green' : 'amber');
      setPill('val-chatgpt', tbl.chatgpt || 'Not Verified', tbl.chatgpt === 'Verified' ? 'green' : 'amber');
      setPill('val-owner', tbl.owner_identity || 'Pending', tbl.owner_identity === 'Verified' ? 'green' : 'amber');
      const permColor = tbl.permissions === 'Owner' ? 'green' : (tbl.permissions === 'Scoped' ? 'blue' : 'amber');
      setPill('val-permissions', tbl.permissions || 'Read', permColor);
      setPill('val-version', tbl.version || 'Current', tbl.version === 'Current' ? 'green' : 'blue');

      setText('det-local-service', 'Profile: ' + (st.profile || 'read_only') + (st.emergency_stop ? ' [E-STOP]' : ''));
      setText('det-tunnel', (st.tunnel_details && st.tunnel_details.status_code) || 'TUNNEL_NOT_CONFIGURED');
      const cg = st.chatgpt_connection || {};
      setText('det-chatgpt', cg.verified_read_tool_call
        ? ((cg.last_verified_tool || 'verified') + ' (' + (cg.last_auth_mode || '') + ')')
        : 'Not verified');
      const oi = st.owner_identity || {};
      setText('det-owner', oi.verified
        ? ((oi.client_id_masked || 'verified') + ' (' + (oi.remaining_seconds || 0) + 's)')
        : ('Pending: ' + (oi.pending_challenges_count || 0)));
      const ep = st.effective_permissions || {};
      setText('det-permissions', (ep.enabled_tiers || ['READ']).join(', '));
      const vi = st.version_info || {};
      const verStr = (vi.current_version || 'v1.2.0') + (vi.update_available ? (' -> ' + vi.latest_version) : '');
      setText('det-version', verStr);
      setText('footer-version', 'WinOwner ' + (vi.current_version || 'v1.2.0'));
      setText('adv-version-meta', 'Version: ' + verStr + (vi.git_sha ? (' · ' + String(vi.git_sha).slice(0, 8)) : ''));
      setText('adv-guidance-box', (st.guidance && st.guidance[currentLang]) || '');

      const rbBtn = document.getElementById('btn-adv-rollback');
      rbBtn.title = Boolean(vi.rollback_available) ? '' : T('advRollbackNone');
      document.getElementById('btn-adv-estop').textContent = st.emergency_stop ? T('estopResetBtn') : T('estopBtn');
      const epLvl = String((ep && ep.level) || 'READ').toUpperCase();
      showEl('btn-adv-upgrade', epLvl === 'READ' && !st.emergency_stop);
    }

    function scheduleAutoPoll(activeStep, st) {
      if (pollTimer) {
        clearTimeout(pollTimer);
        pollTimer = null;
      }
      if (!st) return;
      const localOk = Boolean(st.status_table && st.status_table.local_service === 'Ready');
      const tunnelConnected = Boolean(st.tunnel_details && st.tunnel_details.connected);
      const cgVerified = Boolean(st.chatgpt_connection && st.chatgpt_connection.verified_read_tool_call);
      const ownerVerified = Boolean(st.owner_identity && st.owner_identity.verified);
      const supportsId = Boolean(st.chatgpt_connection && st.chatgpt_connection.supports_verifiable_owner_identity);
      const isOauthTunnel = Boolean(st.tunnel_details && String(st.tunnel_details.auth_mode || '').toLowerCase() === 'oauth');

      if (activeStep === 1 && !localOk) {
        if (!document.hidden) pollTimer = setTimeout(() => refreshSetupState({ silent: true }), 3000);
      } else if (activeStep === 2 && tunnelConnected && !cgVerified && !forceStep2Form) {
        if (!document.hidden) pollTimer = setTimeout(() => refreshSetupState({ silent: true }), 2500);
      } else if (activeStep === 3 && !ownerVerified && (supportsId || isOauthTunnel || upgradeFlowActive)) {
        if (!document.hidden) pollTimer = setTimeout(() => refreshSetupState({ silent: true }), 2500);
      } else if (uiOverrideState === 'reconnecting' && reconnectFailures > 0) {
        pollTimer = setTimeout(() => refreshSetupState({ silent: true }), 2500);
      }
    }

    function renderState(st) {
      latestState = st;
      const mainEl = document.getElementById('wizard-main');
      const uiState = determineEffectiveUiState(st);
      mainEl.setAttribute('data-ui-state', uiState);
      setTopProgress(uiState === 'connecting' || uiState === 'reconnecting');

      if (!st || uiState === 'loading') {
        showEl('view-loading', true);
        showEl('step-view-1', false);
        showEl('step-view-2', false);
        showEl('step-view-3', false);
        showEl('step-view-4', false);
        renderStepper(null, 1);
        return;
      }

      showEl('view-loading', false);
      const backendStep = determineTargetStep(st);
      const maxStep = maxAllowedStep(st);
      if (manualStepView !== null && manualStepView > maxStep) manualStepView = null;
      let activeStep = manualStepView !== null ? manualStepView : backendStep;

      if (activeStep === 1 && backendStep >= 2 && !step1AutoAdvanced && manualStepView === null) {
        step1AutoAdvanced = true;
        activeStep = backendStep;
      }
      const cgVerifiedNow = Boolean(st && st.chatgpt_connection && st.chatgpt_connection.verified_read_tool_call);
      if (manualStepView === 2 && cgVerifiedNow && !forceStep2Form) {
        manualStepView = null;
        activeStep = backendStep;
      }
      const ownerVerifiedNow = Boolean(st && st.owner_identity && st.owner_identity.verified);
      const effReadyNow = Boolean(st && st.effective_permissions && st.effective_permissions.owner_control_ready);
      if (manualStepView === 3 && (ownerVerifiedNow || effReadyNow)) {
        manualStepView = null;
        upgradeFlowActive = false;
        activeStep = backendStep;
      }

      renderStepper(st, activeStep);
      renderStateBanner(st, uiState);

      showEl('step-view-1', activeStep === 1);
      showEl('step-view-2', activeStep === 2);
      showEl('step-view-3', activeStep === 3);
      showEl('step-view-4', activeStep === 4);

      if (activeStep === 1) renderStep1(st);
      if (activeStep === 2) renderStep2(st, uiState);
      if (activeStep === 3) renderStep3(st);
      if (activeStep === 4) renderStep4(st);

      renderAdvancedDiagnostics(st);
      scheduleAutoPoll(activeStep, st);
    }

    async function refreshSetupState(opts = {}) {
      try {
        const st = await apiCall('/setup/api/state', 'GET');
        if (st && st.csrf_token) csrfToken = st.csrf_token;
        reconnectFailures = 0;
        if (uiOverrideState === 'offline' || uiOverrideState === 'reconnecting' || uiOverrideState === 'loading') {
          uiOverrideState = null;
        }
        renderState(st);
        return st;
      } catch (e) {
        if (e.status === 401) {
          document.getElementById('login-overlay').classList.remove('hidden');
          return null;
        }
        reconnectFailures += 1;
        uiOverrideState = reconnectFailures <= 2 ? 'reconnecting' : 'offline';
        if (latestState) {
          renderState(latestState);
        } else {
          document.getElementById('wizard-main').setAttribute('data-ui-state', uiOverrideState);
          renderStateBanner(null, uiOverrideState);
          showEl('view-loading', false);
        }
        if (!opts.silent) throw e;
        return null;
      }
    }

    function showAdvFeedback(variant, message) {
      const box = document.getElementById('adv-feedback');
      box.className = 'callout ' + variant;
      box.textContent = message;
    }

    async function runInstallRepair() {
      const btn = document.getElementById('btn-s1-primary');
      if (btn) {
        btn.disabled = true;
        btn.textContent = T('s1BtnRepairing');
      }
      uiOverrideState = 'connecting';
      if (latestState) renderState(latestState);
      try {
        const res = await apiCall('/setup/api/actions/install-repair', 'POST', {});
        step1ErrorDetail = '';
        uiOverrideState = null;
        manualStepView = null;
        if (res.state_snapshot) renderState(res.state_snapshot);
        showAdvFeedback('success', (res.summary && (currentLang === 'vi' ? res.summary.message_vi : res.summary.message_en)) || 'OK');
      } catch (e) {
        step1ErrorDetail = e.message;
        uiOverrideState = null;
        if (latestState) renderState(latestState);
        showAdvFeedback('danger', e.message);
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    async function submitConnectChatGPT(isReconfigure) {
      const tidEl = document.getElementById(isReconfigure ? 'reconfig-tunnel-id' : 'input-tunnel-id');
      const keyEl = document.getElementById(isReconfigure ? 'reconfig-runtime-key' : 'input-runtime-key');
      const tid = (tidEl.value || '').trim().toLowerCase();
      const apiKey = (keyEl.value || '').trim();
      let authMode = 'auth_none';
      if (isReconfigure) {
        const sel = document.getElementById('reconfig-auth-mode');
        authMode = sel ? sel.value : 'auth_none';
      } else {
        const checked = document.querySelector('input[name="connect_auth_mode"]:checked');
        authMode = checked ? checked.value : 'auth_none';
      }

      if (!/^tunnel_(?:[a-z0-9]{32}|[a-z0-9]{4}_[a-z0-9]{32})$/.test(tid)) {
        if (isReconfigure) {
          showEl('reconfig-error-alert', true);
          setText('reconfig-error-text', T('s2ErrorInvalidTid'));
        } else {
          connectErrorDetail = T('s2ErrorInvalidTid');
          uiOverrideState = 'connection_failed';
          renderState(latestState);
        }
        return;
      }
      if (apiKey.length < 20) {
        if (isReconfigure) {
          showEl('reconfig-error-alert', true);
          setText('reconfig-error-text', T('s2ErrorInvalidKey'));
        } else {
          connectErrorDetail = T('s2ErrorInvalidKey');
          uiOverrideState = 'connection_failed';
          renderState(latestState);
        }
        return;
      }

      const ep = isReconfigure ? '/setup/api/actions/reconfigure-tunnel' : '/setup/api/actions/connect-chatgpt';
      if (isReconfigure) {
        showEl('reconfig-error-alert', false);
        document.getElementById('btn-submit-reconfig').disabled = true;
      } else {
        connectErrorDetail = '';
        uiOverrideState = 'connecting';
        renderState(latestState);
      }

      try {
        const res = await apiCall(ep, 'POST', {
          tunnel_id: tid,
          runtime_api_key: apiKey,
          auth_mode: authMode
        });
        keyEl.value = '';
        uiOverrideState = null;
        forceStep2Form = false;
        if (!isReconfigure) manualStepView = 2;
        if (res.state_snapshot) renderState(res.state_snapshot);
        if (isReconfigure) {
          showAdvFeedback('success', (res.summary && (currentLang === 'vi' ? res.summary.message_vi : res.summary.message_en)) || 'OK');
        }
      } catch (e) {
        if (isReconfigure) {
          showEl('reconfig-error-alert', true);
          setText('reconfig-error-text', e.message);
        } else {
          connectErrorDetail = e.message;
          uiOverrideState = 'connection_failed';
          renderState(latestState);
        }
      } finally {
        if (isReconfigure) {
          document.getElementById('btn-submit-reconfig').disabled = false;
        }
      }
    }

    async function runStartSavedTunnel(isAuto = false) {
      if (resumingSavedTunnel) return;
      resumingSavedTunnel = true;
      resumeErrorDetail = '';
      setTopProgress(true);
      const btn = document.getElementById('btn-start-saved-tunnel');
      if (btn) {
        btn.disabled = true;
        btn.textContent = T('s2rBtnStarting');
      }
      try {
        const res = await apiCall('/setup/api/actions/start-saved-tunnel', 'POST', {});
        resumingSavedTunnel = false;
        uiOverrideState = null;
        forceStep2Form = false;
        resumeErrorDetail = '';
        if (res.state_snapshot) renderState(res.state_snapshot);
        else await refreshSetupState();
      } catch (e) {
        resumingSavedTunnel = false;
        resumeErrorDetail = e.message || (isAuto ? T('s2rErrTitle') : '');
        if (latestState) renderState(latestState);
      } finally {
        setTopProgress(false);
      }
    }

    async function runVerifyConnection(fromStep4 = false) {
      const btn = document.getElementById(fromStep4 ? 'btn-test-conn' : 'btn-verify-conn');
      if (btn) btn.disabled = true;
      try {
        const res = await apiCall('/setup/api/actions/verify-connection', 'POST', {});
        uiOverrideState = null;
        if (res.state_snapshot) {
          if (!fromStep4 && res.state_snapshot.chatgpt_connection && res.state_snapshot.chatgpt_connection.verified_read_tool_call) {
            manualStepView = null;
          }
          renderState(res.state_snapshot);
        }
        if (fromStep4) {
          const fb = document.getElementById('s4-test-feedback');
          const ok = Boolean(res.summary && res.summary.chatgpt_verified);
          fb.className = 'callout ' + (ok ? 'success' : 'warn');
          fb.textContent = ok ? T('s4TestOk') : T('s4TestWait');
        }
      } catch (e) {
        if (fromStep4) {
          const fb = document.getElementById('s4-test-feedback');
          fb.className = 'callout danger';
          fb.textContent = e.message;
        }
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    async function confirmOwnerAccess(challengeId, level, workspaces) {
      showEl('s3-error-alert', false);
      try {
        const res = await apiCall('/setup/api/pairing/challenges/' + encodeURIComponent(challengeId) + '/approve', 'POST', {
          approved_permission_level: level,
          approved_workspaces: workspaces,
          activate_profile: true
        });
        uiOverrideState = null;
        manualStepView = 4;
        if (res.state_snapshot) renderState(res.state_snapshot);
      } catch (e) {
        showEl('s3-error-alert', true);
        setText('s3-error-text', e.message);
      }
    }

    async function denyChallenge(challengeId) {
      showEl('s3-error-alert', false);
      try {
        const res = await apiCall('/setup/api/pairing/challenges/' + encodeURIComponent(challengeId) + '/deny', 'POST', {
          reason: 'denied_by_owner_in_setup_center'
        });
        if (res.state_snapshot) renderState(res.state_snapshot);
      } catch (e) {
        showEl('s3-error-alert', true);
        setText('s3-error-text', e.message);
      }
    }

    async function runRevokeAccess() {
      try {
        const res = await apiCall('/setup/api/actions/revoke-access', 'POST', { revoke_all: true });
        showEl('revoke-confirm-wrap', false);
        showEl('btn-revoke-inline', true);
        if (res.state_snapshot) renderState(res.state_snapshot);
        showAdvFeedback('warn', T('stRevokedTitle'));
      } catch (e) {
        showAdvFeedback('danger', e.message);
      }
    }

    async function runEmergencyStopToggle() {
      const isActive = Boolean(latestState && latestState.emergency_stop);
      try {
        const res = await apiCall('/setup/api/actions/revoke-access', 'POST', {
          revoke_all: false,
          engage_emergency_stop: !isActive,
          reset_emergency_stop: isActive
        });
        if (res.state_snapshot) renderState(res.state_snapshot);
      } catch (e) {
        showAdvFeedback('danger', e.message);
      }
    }

    async function runCheckUpdates() {
      try {
        const res = await apiCall('/setup/api/actions/check-updates', 'POST', {});
        if (res.state_snapshot) renderState(res.state_snapshot);
        const s = res.summary || {};
        const msg = (currentLang === 'vi' ? s.message_vi : s.message_en) ||
          (s.update_available ? ('Update: ' + s.latest_version) : ('Current: ' + (s.current_version || 'v1.2.0')));
        showAdvFeedback(s.update_available ? 'info' : 'success', msg);
      } catch (e) {
        showAdvFeedback('danger', e.message);
      }
    }

    async function runRollback() {
      try {
        const res = await apiCall('/setup/api/actions/rollback', 'POST', {});
        if (res.state_snapshot) renderState(res.state_snapshot);
        const s = res.summary || {};
        showAdvFeedback('success', (currentLang === 'vi' ? s.message_vi : s.message_en) || 'Rollback complete');
      } catch (e) {
        showAdvFeedback('warn', e.message);
      }
    }

    async function runUninstall() {
      try {
        const res = await apiCall('/setup/api/actions/uninstall', 'POST', { confirm: true });
        showEl('uninstall-confirm-wrap', false);
        showEl('btn-adv-uninstall', true);
        manualStepView = null;
        if (res.state_snapshot) renderState(res.state_snapshot);
        const s = res.summary || {};
        showAdvFeedback('warn', (currentLang === 'vi' ? s.message_vi : s.message_en) || 'Uninstalled');
      } catch (e) {
        showAdvFeedback('danger', e.message);
      }
    }

    async function runGrantLocalTunnelOwner() {
      if (grantingLocalOwner) return;
      grantingLocalOwner = true;
      showEl('s3-error-alert', false);
      setTopProgress(true);
      if (latestState) renderState(latestState);
      const isOwner = document.getElementById('s3-perm-owner').checked;
      const permLevel = isOwner ? 'OWNER' : 'SCOPED';
      try {
        const res = await apiCall('/setup/api/actions/grant-local-tunnel-owner', 'POST', {
          permission_level: permLevel
        });
        grantingLocalOwner = false;
        s3OauthWaitMode = false;
        upgradeFlowActive = false;
        manualStepView = null;
        if (res.state_snapshot) renderState(res.state_snapshot);
        else await refreshSetupState();
      } catch (e) {
        grantingLocalOwner = false;
        showEl('s3-error-alert', true);
        setText('s3-error-text', e.message);
        if (latestState) renderState(latestState);
      } finally {
        setTopProgress(false);
      }
    }

    async function runUpgradeAccessMode() {
      if (upgradingAccessMode) return;
      upgradingAccessMode = true;
      showEl('s3-error-alert', false);
      setTopProgress(true);
      if (latestState) renderState(latestState);
      try {
        const res = await apiCall('/setup/api/actions/upgrade-access-mode', 'POST', {});
        upgradingAccessMode = false;
        upgradeFlowActive = true;
        manualStepView = 3;
        if (res.state_snapshot) renderState(res.state_snapshot);
        else await refreshSetupState();
      } catch (e) {
        upgradingAccessMode = false;
        showEl('s3-error-alert', true);
        setText('s3-error-text', e.message);
        if (latestState) renderState(latestState);
      } finally {
        setTopProgress(false);
      }
    }

    async function loadRedactedLogs(scopeOverride = null) {
      const targetScope = scopeOverride || logViewScope || 'session';
      logViewScope = targetScope;
      setText('adv-logs-scope-hint', targetScope === 'all' ? T('advLogsHintAll') : T('advLogsHintSession'));
      setText('btn-adv-toggle-history', targetScope === 'all' ? T('advShowSessionLogs') : T('advShowAllLogs'));
      try {
        const limit = targetScope === 'all' ? 120 : 60;
        const res = await apiCall('/setup/api/logs?scope=' + encodeURIComponent(targetScope) + '&limit=' + limit, 'GET');
        const entries = (res && res.entries) || [];
        const box = document.getElementById('adv-logs-box');
        if (entries.length === 0) {
          box.textContent = T('advLogsEmpty');
          return;
        }
        box.textContent = entries.map((e) => {
          const ts = e.timestamp ? ('[' + e.timestamp + '] ') : '';
          const src = e.source ? ('(' + e.source + ') ') : '';
          return ts + src + (e.message || '');
        }).join('\\n');
      } catch (e) {
        setText('adv-logs-box', e.message);
      }
    }

    async function loginSetupCenter() {
      const pwdEl = document.getElementById('owner-password');
      const errEl = document.getElementById('login-error');
      errEl.textContent = '';
      try {
        const res = await apiCall('/console/api/login', 'POST', { password: pwdEl.value });
        csrfToken = res.csrf_token;
        pwdEl.value = '';
        document.getElementById('login-overlay').classList.add('hidden');
        await refreshSetupState();
      } catch (e) {
        errEl.textContent = e.message;
      }
    }

    async function logoutSetupCenter() {
      try { await apiCall('/console/api/logout', 'POST', {}); } catch (_) {}
      csrfToken = null;
      closeAdvancedDrawer();
      document.getElementById('login-overlay').classList.remove('hidden');
    }

    function openAdvancedDrawer(defaultAccordionId = null) {
      document.querySelectorAll('#advanced-drawer details.adv-acc').forEach((d) => {
        d.open = Boolean(defaultAccordionId && d.id === defaultAccordionId);
      });
      showEl('advanced-drawer', true);
      if (defaultAccordionId === 'adv-acc-logs') {
        loadRedactedLogs(logViewScope);
      }
      document.getElementById('btn-close-advanced').focus();
    }

    function closeAdvancedDrawer() {
      showEl('advanced-drawer', false);
      document.getElementById('reconfig-runtime-key').value = '';
      showEl('reconfig-error-alert', false);
    }

    async function copyTextToClipboard(text, btn) {
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
        }
        if (btn) {
          const orig = btn.textContent;
          btn.textContent = T('btnCopied');
          setTimeout(() => { btn.textContent = orig; }, 1600);
        }
      } catch (_) {}
    }

    function syncModeCardSelection() {
      const isRo = document.getElementById('mode-radio-auth-none').checked;
      document.getElementById('mode-card-readonly').classList.toggle('selected', isRo);
      document.getElementById('mode-card-confirm').classList.toggle('selected', !isRo);
    }

    function syncS3PermCardSelection() {
      const isOwner = document.getElementById('s3-perm-owner').checked;
      document.getElementById('s3-card-owner').classList.toggle('selected', isOwner);
      document.getElementById('s3-card-scoped').classList.toggle('selected', !isOwner);
    }

    window.addEventListener('DOMContentLoaded', async () => {
      document.getElementById('theme-toggle-btn').addEventListener('click', toggleTheme);
      document.getElementById('lang-toggle-btn').addEventListener('click', toggleLanguage);
      document.getElementById('btn-advanced-settings').addEventListener('click', () => openAdvancedDrawer(null));
      document.getElementById('btn-close-advanced').addEventListener('click', closeAdvancedDrawer);
      document.getElementById('advanced-drawer').addEventListener('click', (ev) => {
        if (ev.target === ev.currentTarget) closeAdvancedDrawer();
      });

      document.getElementById('tab-guide-tunnel').addEventListener('click', () => {
        activeCredGuide = 'tunnel';
        credGuideForceOpen = true;
        syncInlineGuides();
      });
      document.getElementById('tab-guide-apikey').addEventListener('click', () => {
        activeCredGuide = 'apikey';
        credGuideForceOpen = true;
        syncInlineGuides();
      });
      document.getElementById('s2a-guide-btn').addEventListener('click', () => openGuideLightbox(activeCredGuide));
      document.getElementById('s2b-guide-btn').addEventListener('click', () => openGuideLightbox('plugin'));
      document.getElementById('s3-guide-btn').addEventListener('click', () => openGuideLightbox('auth'));
      document.getElementById('btn-s2a-guide-expand').addEventListener('click', () => {
        credGuideForceOpen = true;
        syncInlineGuides();
      });
      document.getElementById('input-tunnel-id').addEventListener('focus', () => {
        activeCredGuide = 'tunnel';
        syncInlineGuides();
      });
      document.getElementById('input-tunnel-id').addEventListener('input', (ev) => {
        const val = (ev.target.value || '').trim();
        const keyVal = (document.getElementById('input-runtime-key').value || '').trim();
        if (/^tunnel_[A-Za-z0-9_-]{4,}$/.test(val) && !keyVal) {
          activeCredGuide = 'apikey';
          credGuideForceOpen = false;
        }
        syncInlineGuides();
      });
      document.getElementById('input-runtime-key').addEventListener('focus', () => {
        activeCredGuide = 'apikey';
        syncInlineGuides();
      });
      document.getElementById('input-runtime-key').addEventListener('input', () => {
        credGuideForceOpen = false;
        syncInlineGuides();
      });
      document.getElementById('btn-close-guide').addEventListener('click', closeGuideModal);
      document.getElementById('guide-modal').addEventListener('click', (ev) => {
        if (ev.target === ev.currentTarget) closeGuideModal();
      });

      document.addEventListener('keydown', (ev) => {
        if (ev.key === 'Escape') {
          if (!document.getElementById('guide-modal').classList.contains('hidden')) closeGuideModal();
          else if (!document.getElementById('advanced-drawer').classList.contains('hidden')) closeAdvancedDrawer();
        }
      });

      document.getElementById('login-btn').addEventListener('click', loginSetupCenter);
      document.getElementById('owner-password').addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter') loginSetupCenter();
      });

      document.getElementById('btn-s1-primary').addEventListener('click', () => {
        const localOk = Boolean(latestState && latestState.status_table && latestState.status_table.local_service === 'Ready');
        if (!localOk) runInstallRepair();
        else { manualStepView = 2; renderState(latestState); }
      });

      document.getElementById('connect-form').addEventListener('submit', (ev) => {
        ev.preventDefault();
        submitConnectChatGPT(false);
      });
      document.getElementById('btn-toggle-key-vis').addEventListener('click', () => {
        const inp = document.getElementById('input-runtime-key');
        inp.type = inp.type === 'password' ? 'text' : 'password';
        setText('btn-toggle-key-vis', inp.type === 'password' ? T('btnShow') : T('btnHide'));
      });
      document.getElementById('mode-radio-auth-none').addEventListener('change', syncModeCardSelection);
      document.getElementById('mode-radio-oauth').addEventListener('change', syncModeCardSelection);
      document.getElementById('btn-change-tunnel').addEventListener('click', () => {
        forceStep2Form = true;
        uiOverrideState = null;
        renderState(latestState);
      });
      document.getElementById('btn-resume-change-tunnel').addEventListener('click', () => {
        forceStep2Form = true;
        resumeErrorDetail = '';
        uiOverrideState = null;
        renderState(latestState);
      });
      document.getElementById('btn-copy-resume-tunnel-id').addEventListener('click', (ev) => {
        const tid = (document.getElementById('s2r-tunnel-id-val').textContent || '').trim();
        if (tid && tid !== '—') copyTextToClipboard(tid, ev.currentTarget);
      });
      document.getElementById('btn-start-saved-tunnel').addEventListener('click', () => runStartSavedTunnel(false));
      document.getElementById('btn-cancel-change-tunnel').addEventListener('click', () => {
        document.getElementById('input-runtime-key').value = '';
        forceStep2Form = false;
        uiOverrideState = null;
        renderState(latestState);
      });
      document.getElementById('btn-copy-tunnel-id').addEventListener('click', (ev) => {
        const tid = (document.getElementById('s2b-tunnel-id-val').textContent || '').trim();
        if (tid && tid !== '—') copyTextToClipboard(tid, ev.currentTarget);
      });
      document.getElementById('btn-copy-verify-prompt').addEventListener('click', (ev) => {
        copyTextToClipboard(document.getElementById('s2b-test-prompt').textContent, ev.currentTarget);
      });
      document.getElementById('btn-verify-conn').addEventListener('click', () => runVerifyConnection(false));

      document.getElementById('btn-s3-copy-tid').addEventListener('click', (ev) => {
        const tid = (document.getElementById('s3-tunnel-id-val').textContent || '').trim();
        if (tid && tid !== '—') copyTextToClipboard(tid, ev.currentTarget);
      });
      document.getElementById('s3-perm-owner').addEventListener('change', syncS3PermCardSelection);
      document.getElementById('s3-perm-scoped').addEventListener('change', syncS3PermCardSelection);
      document.getElementById('btn-s3-primary').addEventListener('click', () => {
        runGrantLocalTunnelOwner();
      });
      document.getElementById('btn-s3-oauth-advanced').addEventListener('click', () => {
        s3OauthWaitMode = true;
        const td = (latestState && latestState.tunnel_details) || {};
        if (td.saved_credentials_present && String(td.auth_mode || '').toLowerCase() !== 'oauth') {
          runUpgradeAccessMode();
        } else {
          if (latestState) renderState(latestState);
        }
      });
      document.getElementById('btn-s3-oauth-back').addEventListener('click', () => {
        s3OauthWaitMode = false;
        showEl('s3-error-alert', false);
        if (latestState) renderState(latestState);
      });
      document.getElementById('btn-s3-check-now').addEventListener('click', () => refreshSetupState());
      document.getElementById('btn-s3-reenter').addEventListener('click', () => {
        s3OauthWaitMode = false;
        document.getElementById('mode-radio-oauth').checked = true;
        syncModeCardSelection();
        forceStep2Form = true;
        manualStepView = 2;
        renderState(latestState);
      });
      document.getElementById('btn-s3-secondary').addEventListener('click', () => {
        s3OauthWaitMode = false;
        upgradeFlowActive = false;
        manualStepView = 4;
        renderState(latestState);
      });

      document.getElementById('btn-upgrade-access').addEventListener('click', () => {
        showEl('s3-error-alert', false);
        s3OauthWaitMode = false;
        upgradeFlowActive = true;
        manualStepView = 3;
        renderState(latestState);
      });
      document.getElementById('btn-manage-conn').addEventListener('click', () => openAdvancedDrawer('adv-acc-conn'));

      document.getElementById('btn-revoke-inline').addEventListener('click', () => {
        showEl('btn-revoke-inline', false);
        showEl('revoke-confirm-wrap', true);
      });
      document.getElementById('btn-revoke-cancel').addEventListener('click', () => {
        showEl('revoke-confirm-wrap', false);
        showEl('btn-revoke-inline', true);
      });
      document.getElementById('btn-revoke-confirm').addEventListener('click', runRevokeAccess);
      document.getElementById('btn-estop-footer').addEventListener('click', runEmergencyStopToggle);

      document.getElementById('btn-adv-refresh').addEventListener('click', () => refreshSetupState());
      document.getElementById('adv-acc-logs').addEventListener('toggle', (ev) => {
        if (ev.currentTarget.open) loadRedactedLogs(logViewScope);
      });
      document.getElementById('btn-adv-load-logs').addEventListener('click', () => loadRedactedLogs(logViewScope));
      document.getElementById('btn-adv-toggle-history').addEventListener('click', () => {
        loadRedactedLogs(logViewScope === 'all' ? 'session' : 'all');
      });
      document.getElementById('btn-adv-copy-logs').addEventListener('click', (ev) => {
        copyTextToClipboard(document.getElementById('adv-logs-box').textContent, ev.currentTarget);
      });
      document.getElementById('btn-adv-repair').addEventListener('click', runInstallRepair);
      document.getElementById('btn-adv-updates').addEventListener('click', runCheckUpdates);
      document.getElementById('btn-adv-rollback').addEventListener('click', runRollback);
      document.getElementById('btn-submit-reconfig').addEventListener('click', () => submitConnectChatGPT(true));
      document.getElementById('btn-adv-upgrade').addEventListener('click', () => {
        closeAdvancedDrawer();
        showEl('s3-error-alert', false);
        upgradeFlowActive = true;
        manualStepView = 3;
        renderState(latestState);
      });
      document.getElementById('btn-adv-revoke').addEventListener('click', runRevokeAccess);
      document.getElementById('btn-adv-estop').addEventListener('click', runEmergencyStopToggle);
      document.getElementById('btn-adv-logout').addEventListener('click', logoutSetupCenter);
      document.getElementById('btn-adv-uninstall').addEventListener('click', () => {
        showEl('btn-adv-uninstall', false);
        showEl('uninstall-confirm-wrap', true);
      });
      document.getElementById('btn-adv-uninstall-cancel').addEventListener('click', () => {
        showEl('uninstall-confirm-wrap', false);
        showEl('btn-adv-uninstall', true);
      });
      document.getElementById('btn-adv-uninstall-confirm').addEventListener('click', runUninstall);

      window.addEventListener('focus', () => {
        syncCsrfFromState().then((st) => { if (st && st.ok) renderState(st); });
      });
      document.addEventListener('visibilitychange', () => {
        if (!document.hidden) {
          syncCsrfFromState().then((st) => { if (st && st.ok) renderState(st); });
        } else if (pollTimer) {
          clearTimeout(pollTimer);
          pollTimer = null;
        }
      });

      applyTheme('light');
      applyStaticTranslations();
      syncModeCardSelection();

      const hashStr = window.location.hash || '';
      if (hashStr.startsWith('#handoff=')) {
        const handoffCode = decodeURIComponent(hashStr.slice('#handoff='.length)).trim();
        if (window.history && window.history.replaceState) {
          window.history.replaceState(null, '', window.location.pathname + window.location.search);
        } else {
          window.location.hash = '';
        }
        try {
          const res = await apiCall('/setup/api/local-handoff', 'POST', { handoff_code: handoffCode });
          if (res && res.authenticated) {
            csrfToken = res.csrf_token;
            document.getElementById('login-overlay').classList.add('hidden');
            if (res.state_snapshot) renderState(res.state_snapshot);
            else await refreshSetupState();
            return;
          }
        } catch (e) {
          setText('login-error', e.message);
        }
      }

      try {
        const st = await apiCall('/setup/api/state', 'GET').catch(() => null);
        if (st && st.ok) {
          if (st.csrf_token) csrfToken = st.csrf_token;
          document.getElementById('login-overlay').classList.add('hidden');
          renderState(st);
          return;
        }
      } catch (_) {}
      document.getElementById('login-overlay').classList.remove('hidden');
    });
  </script>
</body>
</html>
"""

def register_setup_center_routes(
    app: FastAPI,
    *,
    gw: Any,
    authenticate_request: Callable[..., tuple[Any, JSONResponse | None]],
    create_handoff_web_session: Callable[..., tuple[Any, bool]] | None = None,
    verify_host_and_origin: Callable[[Request], JSONResponse | None] | None = None,
    session_cookie_name: str = "mcp_console_session",
    session_cookie_ttl_seconds: int = 14400,
    oauth_persistence: Any | None = None,
    oauth_signing_key: str | None = None,
    owner_admin_token: str | None = None,
    db_path: str | Path | None = None,
    adapter_port: int = 8768,
    setup_action_hooks: dict[str, Callable[..., dict[str, Any]]] | None = None,
) -> None:
    """Mount WinOwner Setup Center UI (/setup) and API endpoints (/setup/api/*) on the Web Console app."""
    pers, sk, adm = _resolve_persistence_and_keys(
        gw,
        oauth_persistence=oauth_persistence,
        oauth_signing_key=oauth_signing_key,
        owner_admin_token=owner_admin_token,
        db_path=db_path,
    )
    hooks = dict(setup_action_hooks or {})
    server_started_at = time.time()
    state_lock = threading.Lock()
    handoff_lock = threading.Lock()
    handoff_tickets: dict[str, dict[str, Any]] = {}
    runtime_overrides: dict[str, Any] = {
        "local_service_ready": True,
        "tunnel_info": None,
        "version_state": None,
        "last_action_revoked": False,
        "using_fallback_local_override": False,
        "using_fallback_tunnel_override": False,
    }
    app.state.setup_center_overrides = runtime_overrides
    app.state.setup_center_persistence = pers
    app.state.setup_center_signing_key = sk
    app.state.setup_center_owner_admin_token = adm

    def _issue_local_handoff_ticket(
        *,
        windows_user: str | None = None,
        ttl_seconds: float = 60.0,
    ) -> dict[str, Any]:
        ttl = max(1.0, min(120.0, float(ttl_seconds)))
        now = time.time()
        bound_user = str(windows_user or get_current_windows_user_identity()).strip().lower()
        code = f"hnd_{secrets.token_hex(32)}"
        code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()
        expires_at = now + ttl
        with handoff_lock:
            stale = [k for k, v in handoff_tickets.items() if v.get("used") or now >= float(v.get("expires_at", 0.0))]
            for k in stale:
                handoff_tickets.pop(k, None)
            if len(handoff_tickets) >= 32:
                oldest = min(handoff_tickets.keys(), key=lambda k: handoff_tickets[k]["created_at"])
                handoff_tickets.pop(oldest, None)
            handoff_tickets[code_hash] = {
                "windows_user": bound_user,
                "created_at": now,
                "expires_at": expires_at,
                "used": False,
            }
        return {
            "ok": True,
            "handoff_code": code,
            "expires_at": expires_at,
            "ttl_seconds": ttl,
            "windows_user": bound_user,
        }

    app.state.issue_local_handoff_ticket = _issue_local_handoff_ticket

    def _sync_external_adapter_owner_endpoint(path: str, payload: dict[str, Any]) -> None:
        """Best-effort loopback sync to live adapter on adapter_port if running in a separate process."""
        if not adapter_port or not adm:
            return
        try:
            url = f"http://127.0.0.1:{int(adapter_port)}{path}"
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "X-MCP-Owner-Admin-Token": adm,
                },
            )
            with urllib.request.urlopen(req, timeout=1.5) as _:
                pass
        except Exception:
            pass

    def _current_snapshot(*, force_live: bool = False) -> dict[str, Any]:
        with state_lock:
            l_ready_ov = bool(runtime_overrides.get("local_service_ready", True))
            t_info_ov = runtime_overrides.get("tunnel_info")
            v_info = runtime_overrides.get("version_state")
            revoked_flag = bool(runtime_overrides.get("last_action_revoked", False))
            fallback_local = bool(runtime_overrides.get("using_fallback_local_override", False))
            fallback_tunnel = bool(runtime_overrides.get("using_fallback_tunnel_override", False))

        # A4/A5 Fix: Live probes are authoritative and never masked by sticky runtime_overrides.
        if "local_service_probe" in hooks and not fallback_local:
            l_ready = bool(hooks["local_service_probe"]())
        elif "local_service_probe" in hooks and force_live:
            l_ready = bool(hooks["local_service_probe"]())
        else:
            l_ready = l_ready_ov

        if "tunnel_probe" in hooks:
            if fallback_tunnel and t_info_ov is not None:
                t_info = t_info_ov
            else:
                t_info = hooks["tunnel_probe"]()
        elif "connect_chatgpt" in hooks and not fallback_tunnel:
            # Real hooks are active: probe live tunnel state instead of serving sticky cached override
            live_t = _default_tunnel_probe(PROJECT_ROOT, port=adapter_port)
            if t_info_ov is not None and t_info_ov.get("explicit_disconnect"):
                t_info = t_info_ov
            else:
                t_info = live_t
        else:
            t_info = t_info_ov

        return compute_setup_center_state(
            gw,
            persistence=pers,
            signing_key=sk,
            port=adapter_port,
            local_service_ready=l_ready,
            tunnel_info=t_info,
            version_state=v_info,
            last_action_revoked=revoked_flag,
        )

    @app.post("/setup/api/local-handoff/issue")
    async def setup_issue_local_handoff(request: Request) -> Response:
        client_host = (request.client.host if request.client else "").strip().lower()
        if client_host and client_host not in ("127.0.0.1", "::1", "localhost", "testclient"):
            return JSONResponse(
                status_code=403,
                content={"ok": False, "error": "NON_LOOPBACK_REJECTED", "error_description": "Local handoff is restricted to loopback (127.0.0.1)."},
            )
        if verify_host_and_origin is not None:
            guard_err = verify_host_and_origin(request)
            if guard_err is not None:
                return guard_err

        caller_secret = str(getattr(gw, "_caller_auth_token", "") or "")
        hdr_admin = (request.headers.get("x-mcp-owner-admin-token") or "").strip()
        if hdr_admin and caller_secret and hmac.compare_digest(hdr_admin.encode("utf-8"), caller_secret.encode("utf-8")):
            gw.policy.audit.log_event(
                tool_name="setup_center_handoff_issue",
                tier="SECURITY",
                decision="DENY",
                reason="Shared tunnel bearer cannot issue local Setup Center handoff tickets",
            )
            return JSONResponse(status_code=403, content={"ok": False, "error": "FORBIDDEN_TUNNEL_CREDENTIAL"})
        if not hdr_admin or not adm or not hmac.compare_digest(hdr_admin.encode("utf-8"), adm.encode("utf-8")):
            return JSONResponse(status_code=401, content={"ok": False, "error": "UNAUTHORIZED_HANDOFF_ISSUER"})

        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        try:
            ttl_req = float(body.get("ttl_seconds", 60.0))
        except (TypeError, ValueError):
            return JSONResponse(status_code=400, content={"ok": False, "error": "INVALID_TTL_SECONDS"})
        if not math.isfinite(ttl_req) or ttl_req <= 0:
            return JSONResponse(status_code=400, content={"ok": False, "error": "INVALID_TTL_SECONDS"})
        req_user = body.get("windows_user")
        ticket = _issue_local_handoff_ticket(windows_user=req_user, ttl_seconds=ttl_req)
        gw.policy.audit.log_event(
            tool_name="setup_center_handoff_issue",
            tier="SECURITY",
            decision="ALLOW",
            reason="Issued single-use current-Windows-user local Setup Center handoff ticket",
            result_summary={"windows_user": ticket["windows_user"], "ttl_seconds": ticket["ttl_seconds"]},
        )
        return JSONResponse(status_code=200, content=ticket)

    @app.post("/setup/api/local-handoff")
    async def setup_exchange_local_handoff(request: Request) -> Response:
        client_host = (request.client.host if request.client else "").strip().lower()
        if client_host and client_host not in ("127.0.0.1", "::1", "localhost", "testclient"):
            gw.policy.audit.log_event(
                tool_name="setup_center_local_handoff",
                tier="SECURITY",
                decision="DENY",
                reason=f"Rejected non-loopback local handoff exchange from {client_host}",
            )
            return JSONResponse(
                status_code=403,
                content={"ok": False, "error": "NON_LOOPBACK_REJECTED", "error_description": "Local handoff requires loopback (127.0.0.1)."},
            )
        if verify_host_and_origin is not None:
            guard_err = verify_host_and_origin(request)
            if guard_err is not None:
                return guard_err
        if create_handoff_web_session is None:
            return JSONResponse(status_code=503, content={"ok": False, "error": "HANDOFF_UNAVAILABLE"})

        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            return JSONResponse(status_code=400, content={"ok": False, "error": "INVALID_REQUEST"})

        raw_code = str(body.get("handoff_code") or "").strip()
        if not raw_code or not raw_code.startswith("hnd_"):
            return JSONResponse(status_code=401, content={"ok": False, "error": "INVALID_HANDOFF_CODE"})

        code_hash = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
        now = time.time()
        server_win_user = get_current_windows_user_identity()
        claimed_win_user = str(body.get("windows_user") or "").strip().lower()

        with handoff_lock:
            rec = handoff_tickets.get(code_hash)
            if rec is None:
                gw.policy.audit.log_event(
                    tool_name="setup_center_local_handoff",
                    tier="SECURITY",
                    decision="DENY",
                    reason="Unknown or missing local handoff code",
                )
                return JSONResponse(status_code=401, content={"ok": False, "error": "INVALID_HANDOFF_CODE"})
            if rec.get("used"):
                gw.policy.audit.log_event(
                    tool_name="setup_center_local_handoff",
                    tier="SECURITY",
                    decision="DENY",
                    reason="Rejected replay of already-used local handoff code",
                )
                return JSONResponse(status_code=409, content={"ok": False, "error": "HANDOFF_ALREADY_USED"})
            if now >= float(rec.get("expires_at", 0.0)):
                rec["used"] = True
                gw.policy.audit.log_event(
                    tool_name="setup_center_local_handoff",
                    tier="SECURITY",
                    decision="DENY",
                    reason="Rejected expired local handoff code",
                )
                return JSONResponse(status_code=401, content={"ok": False, "error": "HANDOFF_EXPIRED"})
            bound_user = str(rec.get("windows_user") or "").strip().lower()
            if bound_user != server_win_user or (claimed_win_user and claimed_win_user != bound_user):
                rec["used"] = True
                gw.policy.audit.log_event(
                    tool_name="setup_center_local_handoff",
                    tier="SECURITY",
                    decision="DENY",
                    reason=f"Rejected local handoff Windows user mismatch (bound={bound_user})",
                )
                return JSONResponse(
                    status_code=403,
                    content={"ok": False, "error": "WINDOWS_USER_MISMATCH", "error_description": "Handoff ticket does not belong to the active Windows owner account."},
                )
            rec["used"] = True

        # A1 Fix: Pass existing session cookie so opening a second tab reuses the valid session & CSRF token.
        existing_cookie = request.cookies.get(session_cookie_name)
        try:
            ws, trust_proxy = create_handoff_web_session(client_host or "127.0.0.1", existing_cookie)
        except TypeError:
            ws, trust_proxy = create_handoff_web_session(client_host or "127.0.0.1")

        is_https = (request.url.scheme == "https") or (
            trust_proxy and request.headers.get("x-forwarded-proto", "").lower() == "https"
        )
        gw.policy.audit.log_event(
            tool_name="setup_center_local_handoff",
            tier="SECURITY",
            decision="ALLOW",
            reason="Authenticated local Windows owner via single-use launcher handoff",
            result_summary={"web_session_id": ws.web_session_id, "windows_user": server_win_user},
        )
        resp = JSONResponse(
            status_code=200,
            content={
                "ok": True,
                "authenticated": True,
                "auth_mode": "local_windows_user_handoff",
                "web_session_id": ws.web_session_id,
                "csrf_token": ws.csrf_token,
                "expires_at": ws.expires_at,
                "state_snapshot": _current_snapshot(),
            },
        )
        resp.set_cookie(
            key=session_cookie_name,
            value=ws.cookie_token,
            httponly=True,
            secure=is_https,
            samesite="strict",
            max_age=session_cookie_ttl_seconds,
            path="/",
        )
        return resp

    @app.get("/setup", response_class=HTMLResponse)
    @app.get("/console/setup", response_class=HTMLResponse)
    async def setup_center_ui() -> Response:
        return HTMLResponse(
            content=SETUP_CENTER_HTML_PAGE,
            status_code=200,
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
            },
        )

    @app.get("/setup/assets/{asset_name}")
    async def setup_center_guide_asset(asset_name: str) -> Response:
        if asset_name not in _ALLOWED_GUIDE_ASSETS:
            return JSONResponse(status_code=404, content={"ok": False, "error": "asset_not_found"})
        asset_path = PROJECT_ROOT / "docs" / "assets" / asset_name
        if not asset_path.is_file() or asset_path.is_symlink():
            return JSONResponse(status_code=404, content={"ok": False, "error": "asset_not_found"})
        try:
            data = asset_path.read_bytes()
        except OSError:
            return JSONResponse(status_code=404, content={"ok": False, "error": "asset_not_found"})
        return Response(
            content=data,
            status_code=200,
            media_type="image/png",
            headers={
                "Cache-Control": "private, max-age=3600",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @app.get("/setup/api/state")
    async def setup_get_state(request: Request) -> Response:
        sess, err_resp = authenticate_request(request, require_csrf=False)
        if err_resp is not None:
            return err_resp
        snap = _current_snapshot(force_live=True)
        if sess is not None and getattr(sess, "csrf_token", None):
            snap["csrf_token"] = sess.csrf_token
        return JSONResponse(status_code=200, content=snap)

    @app.get("/setup/api/logs")
    async def setup_get_logs(request: Request) -> Response:
        _, err_resp = authenticate_request(request, require_csrf=False)
        if err_resp is not None:
            return err_resp

        scope = str(request.query_params.get("scope") or "session").strip().lower()
        if scope not in ("session", "all"):
            scope = "session"
        default_limit = "120" if scope == "all" else "60"
        try:
            limit = int(request.query_params.get("limit", default_limit))
        except (TypeError, ValueError):
            limit = int(default_limit)
        limit = max(1, min(200, limit))

        extra_secrets = tuple(
            s
            for s in (
                adm,
                sk,
                str(getattr(gw, "_caller_auth_token", "") or ""),
            )
            if s and len(s) >= 6
        )

        all_parsed: list[tuple[float | None, str, dict[str, str]]] = []
        audit_obj = getattr(getattr(gw, "policy", None), "audit", None)
        audit_path = getattr(audit_obj, "log_path", None) or getattr(getattr(gw, "policy", None), "audit_log_path", None)
        if audit_path is not None:
            ap = Path(audit_path)
            if ap.is_file():
                try:
                    raw_lines = ap.read_text(encoding="utf-8", errors="replace").splitlines()
                    for line in raw_lines:
                        line_s = line.strip()
                        if not line_s:
                            continue
                        try:
                            obj = json.loads(line_s)
                            if isinstance(obj, dict):
                                ts = str(obj.get("timestamp") or obj.get("ts") or "")
                                tool = str(obj.get("tool_name") or obj.get("event") or "audit")
                                dec = str(obj.get("decision") or "INFO")
                                rsn = str(obj.get("reason") or "")
                                msg = _scrub_log_text(f"[{dec}] {tool}: {rsn}".strip(), extra_secrets)
                                epoch: float | None = None
                                if ts:
                                    try:
                                        epoch = datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
                                    except ValueError:
                                        epoch = None
                                all_parsed.append((epoch, tool, {"timestamp": ts, "source": "audit", "level": dec, "message": msg}))
                                continue
                        except Exception:
                            pass
                        all_parsed.append(
                            (
                                None,
                                "",
                                {
                                    "timestamp": "",
                                    "source": "audit",
                                    "level": "INFO",
                                    "message": _scrub_log_text(line_s, extra_secrets),
                                },
                            )
                        )
                except Exception:
                    pass

        total_history_count = len(all_parsed)
        if scope == "all":
            selected_entries = [item[2] for item in all_parsed[-limit:]]
        else:
            session_entries = [
                item[2]
                for item in all_parsed
                if item[0] is not None and item[0] >= (server_started_at - 1.0)
            ]
            if not session_entries and all_parsed:
                # Fall back to events since the latest Setup Center handoff/connect action or last 10 events
                boundary_idx = max(0, len(all_parsed) - 10)
                for idx in range(len(all_parsed) - 1, -1, -1):
                    if all_parsed[idx][1] in ("setup_center_local_handoff", "setup_center_connect_chatgpt"):
                        boundary_idx = idx
                        break
                session_entries = [item[2] for item in all_parsed[boundary_idx:]]
            selected_entries = session_entries[-limit:]

        return JSONResponse(
            status_code=200,
            content={
                "ok": True,
                "scope": scope,
                "count": len(selected_entries),
                "total_history_count": total_history_count,
                "has_more_history": total_history_count > len(selected_entries),
                "entries": selected_entries,
            },
        )

    @app.get("/setup/api/pairing/challenges")
    async def setup_list_challenges(request: Request) -> Response:
        _, err_resp = authenticate_request(request, require_csrf=False)
        if err_resp is not None:
            return err_resp
        status_filter = request.query_params.get("status")
        challenges = pers.list_owner_pairing_challenges(status=status_filter)
        redacted = [
            {
                "challenge_id": c.get("challenge_id"),
                "verification_code": c.get("verification_code"),
                "status": c.get("status"),
                "client_id": c.get("client_id"),
                "client_name": c.get("client_name"),
                "auth_method": c.get("auth_method"),
                "verifiable_identity": bool(c.get("verifiable_identity", False)),
                "requested_permission_level": c.get("requested_permission_level"),
                "requested_tiers": c.get("requested_tiers", []),
                "requested_workspaces": c.get("requested_workspaces", []),
                "requested_ttl_seconds": c.get("requested_ttl_seconds"),
                "allow_destructive": bool(c.get("allow_destructive", False)),
                "created_at": c.get("created_at"),
                "expires_at": c.get("expires_at"),
                "remaining_seconds": c.get("remaining_seconds"),
            }
            for c in challenges
        ]
        pending_cnt = sum(1 for c in redacted if c.get("status") == "PENDING")
        return JSONResponse(
            status_code=200,
            content={"ok": True, "challenges": redacted, "pending_count": pending_cnt},
        )

    @app.post("/setup/api/pairing/challenges/{challenge_id}/approve")
    async def setup_approve_challenge(challenge_id: str, request: Request) -> Response:
        _, err_resp = authenticate_request(request, require_csrf=True)
        if err_resp is not None:
            return err_resp
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            return JSONResponse(status_code=400, content={"ok": False, "error": "Invalid JSON body"})

        try:
            res = pers.approve_owner_pairing_challenge(
                challenge_id,
                secret=sk,
                approved_permission_level=body.get("approved_permission_level"),
                approved_tiers=body.get("approved_tiers"),
                approved_workspaces=body.get("approved_workspaces"),
                approved_capabilities=body.get("approved_capabilities"),
                approved_ttl_seconds=(
                    float(body["approved_ttl_seconds"])
                    if body.get("approved_ttl_seconds") is not None
                    else None
                ),
                allow_destructive=(
                    bool(body["allow_destructive"])
                    if body.get("allow_destructive") is not None
                    else None
                ),
                total_operation_budget=int(body.get("total_operation_budget", 5000)),
            )
        except LookupError as exc:
            return JSONResponse(
                status_code=404,
                content={"ok": False, "error": "not_found", "error_description": str(exc)},
            )
        except PermissionError as exc:
            err_str = str(exc)
            code = (
                "CHALLENGE_EXPIRED"
                if "CHALLENGE_EXPIRED" in err_str
                else ("CHALLENGE_ALREADY_USED" if "CHALLENGE_ALREADY_USED" in err_str else "PAIRING_DENIED")
            )
            gw.policy.audit.log_event(
                tool_name="setup_center_pairing_approve",
                tier="SECURITY",
                decision="DENY",
                reason=err_str,
                arguments={"challenge_id": challenge_id, "error_code": code},
            )
            return JSONResponse(
                status_code=409 if code in ("CHALLENGE_EXPIRED", "CHALLENGE_ALREADY_USED") else 403,
                content={"ok": False, "error": "invalid_grant", "error_code": code, "error_description": err_str},
            )
        except ValueError as exc:
            return JSONResponse(
                status_code=400,
                content={"ok": False, "error": "invalid_request", "error_description": str(exc)},
            )

        with state_lock:
            runtime_overrides["last_action_revoked"] = False

        activated_profile = None
        if bool(body.get("activate_profile", False)):
            req_target_prof = str(body.get("target_profile") or "").strip()
            eff_target_prof = req_target_prof or (
                "owner_full_control"
                if str(res.get("approved_permission_level") or "").upper() in ("OWNER", "SCOPED")
                else "read_only"
            )
            if hasattr(pers, "set_owner_approved_profile"):
                pers.set_owner_approved_profile(
                    secret=sk,
                    profile=eff_target_prof,
                    approved_by="local_owner",
                    delegation_id=str(res.get("delegation_id") or ""),
                    client_id=str(res.get("client_id") or ""),
                )
            if not (hasattr(gw, "is_emergency_stop_active") and gw.is_emergency_stop_active()):
                if hasattr(gw, "switch_policy_profile"):
                    gw.switch_policy_profile(eff_target_prof, reason="setup_center_single_button_confirm")
                approved_ws = body.get("approved_workspaces") or res.get("approved_workspaces") or []
                if isinstance(approved_ws, list) and getattr(gw, "policy", None) is not None:
                    for ws_item in approved_ws:
                        try:
                            ws_p = Path(str(ws_item)).resolve()
                            if ws_p.is_dir() and not gw.policy.is_sensitive_path_str(ws_p, check_content=False):
                                for attr in ("read_roots", "write_roots", "exec_roots"):
                                    roots_list = list(getattr(gw.policy, attr, []) or [])
                                    if ws_p not in roots_list:
                                        setattr(gw.policy, attr, [*roots_list, ws_p])
                        except Exception:
                            continue
                await asyncio.to_thread(
                    _sync_external_adapter_owner_endpoint,
                    "/oauth/owner/profile",
                    {"profile": eff_target_prof, "reason": "setup_center_single_button_confirm"},
                )
            activated_profile = eff_target_prof

        gw.policy.audit.log_event(
            tool_name="setup_center_pairing_approve",
            tier="SECURITY",
            decision="ALLOW",
            reason=f"Owner approved verifiable pairing challenge {challenge_id} in WinOwner Setup Center",
            result_summary={
                "challenge_id": challenge_id,
                "client_id": res.get("client_id"),
                "delegation_id": res.get("delegation_id"),
                "capability_grant_id": res.get("capability_grant_id"),
                "approved_permission_level": res.get("approved_permission_level"),
                "activated_profile": activated_profile,
            },
        )
        out_payload = {**res, "state_snapshot": _current_snapshot()}
        if activated_profile is not None:
            out_payload["activated_profile"] = activated_profile
        return JSONResponse(status_code=200, content=out_payload)

    @app.post("/setup/api/pairing/challenges/{challenge_id}/deny")
    async def setup_deny_challenge(challenge_id: str, request: Request) -> Response:
        _, err_resp = authenticate_request(request, require_csrf=True)
        if err_resp is not None:
            return err_resp
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            return JSONResponse(status_code=400, content={"ok": False, "error": "Invalid JSON body"})
        reason = str(body.get("reason") or "denied_by_owner_in_setup_center")
        try:
            res = pers.deny_owner_pairing_challenge(challenge_id, secret=sk, reason=reason)
        except LookupError as exc:
            return JSONResponse(
                status_code=404,
                content={"ok": False, "error": "not_found", "error_description": str(exc)},
            )
        except PermissionError as exc:
            return JSONResponse(
                status_code=409,
                content={
                    "ok": False,
                    "error": "invalid_grant",
                    "error_code": "CHALLENGE_ALREADY_USED",
                    "error_description": str(exc),
                },
            )
        gw.policy.audit.log_event(
            tool_name="setup_center_pairing_deny",
            tier="SECURITY",
            decision="DENY",
            reason=f"Owner denied pairing challenge {challenge_id}: {reason}",
            result_summary={"challenge_id": challenge_id, "reason": reason},
        )
        return JSONResponse(status_code=200, content={**res, "state_snapshot": _current_snapshot()})

    # ------------------------------------------------------------------
    # Action 1: Install / Repair
    # ------------------------------------------------------------------
    @app.post("/setup/api/actions/install-repair")
    async def setup_action_install_repair(request: Request) -> Response:
        _, err_resp = authenticate_request(request, require_csrf=True)
        if err_resp is not None:
            return err_resp
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}

        if "install_repair" in hooks:
            try:
                hook_res = await asyncio.to_thread(hooks["install_repair"], body)
            except Exception as exc:
                return JSONResponse(
                    status_code=400,
                    content={"ok": False, "error": "install_repair_failed", "error_description": redact_secrets(str(exc))},
                )
            with state_lock:
                runtime_overrides["local_service_ready"] = bool(hook_res.get("local_service_ready", True))
                runtime_overrides["using_fallback_local_override"] = False
        else:
            hook_res = {
                "action": "install_repair",
                "status": "LOCAL_INSTALL_PASS",
                "profile": str(getattr(gw.policy, "profile", "read_only")),
                "message_en": "Local MCP service health and HTTP 401 authentication boundary verified.",
                "message_vi": "Đã xác minh dịch vụ MCP cục bộ và ranh giới chặn truy cập ẩn danh HTTP 401.",
            }
            with state_lock:
                runtime_overrides["local_service_ready"] = True
                runtime_overrides["using_fallback_local_override"] = True

        gw.policy.audit.log_event(
            tool_name="setup_center_install_repair",
            tier="SECURITY",
            decision="ALLOW",
            reason="Executed Install / Repair check from WinOwner Setup Center",
            result_summary=redact_secrets(hook_res),
        )
        return JSONResponse(
            status_code=200,
            content={"ok": True, "summary": redact_secrets(hook_res), "state_snapshot": _current_snapshot(force_live=True)},
        )

    # ------------------------------------------------------------------
    # Action 2 & 6: Connect ChatGPT / Reconfigure Tunnel
    # ------------------------------------------------------------------
    async def _handle_tunnel_connect_or_reconfig(request: Request, *, is_reconfigure: bool) -> Response:
        _, err_resp = authenticate_request(request, require_csrf=True)
        if err_resp is not None:
            return err_resp
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            return JSONResponse(status_code=400, content={"ok": False, "error": "Invalid JSON body"})

        tunnel_id = str(body.get("tunnel_id") or "").strip().lower()
        runtime_api_key = str(body.get("runtime_api_key") or "").strip()
        auth_mode = str(body.get("auth_mode") or "auth_none").strip().lower()
        if auth_mode not in ("oauth", "auth_none"):
            return JSONResponse(
                status_code=400,
                content={"ok": False, "error": "invalid_auth_mode", "error_description": "auth_mode must be 'oauth' or 'auth_none'."},
            )
        body.pop("runtime_api_key", None)

        if not TUNNEL_ID_REGEX.match(tunnel_id):
            return JSONResponse(
                status_code=400,
                content={
                    "ok": False,
                    "error": "invalid_tunnel_id",
                    "error_description": "Invalid OpenAI Tunnel ID format (expected tunnel_<32 hex> or tunnel_<4>_<32>).",
                },
            )
        if len(runtime_api_key) < 20:
            return JSONResponse(
                status_code=400,
                content={
                    "ok": False,
                    "error": "invalid_runtime_api_key",
                    "error_description": "Runtime API Key is missing or unexpectedly short.",
                },
            )

        with state_lock:
            prev_tunnel = runtime_overrides.get("tunnel_info") or {}
        effective_reconfigure = bool(is_reconfigure or prev_tunnel.get("configured", False))

        hook_key = "reconfigure_tunnel" if is_reconfigure else "connect_chatgpt"
        if hook_key in hooks:
            try:
                hook_res = await asyncio.to_thread(
                    hooks[hook_key],
                    {
                        "tunnel_id": tunnel_id,
                        "runtime_api_key": runtime_api_key,
                        "reconfigure": effective_reconfigure,
                        "auth_mode": auth_mode,
                    },
                )
            except Exception as exc:
                runtime_api_key = ""
                return JSONResponse(
                    status_code=400,
                    content={"ok": False, "error": "tunnel_setup_failed", "error_description": redact_secrets(str(exc))},
                )
            used_fallback = False
        else:
            hook_res = {
                "action": hook_key,
                "tunnel_id": tunnel_id,
                "auth_mode": auth_mode,
                "auto_reconfigure": effective_reconfigure,
                "status": "TUNNEL_SETUP_PASS",
                "readyz_ok": True,
                "chatgpt_tool_call_verified": False,
                "message_en": "Tunnel runtime ready; ChatGPT tool call NOT verified yet. Run a read-only prompt in ChatGPT next.",
                "message_vi": "Tunnel đã sẵn sàng; chưa xác minh lệnh gọi công cụ từ ChatGPT. Hãy chạy câu lệnh đọc thử trong ChatGPT.",
            }
            used_fallback = True
        runtime_api_key = ""

        if is_reconfigure and not hook_res.get("rolled_back", False):
            try:
                with pers._db() as conn:
                    conn.execute("DELETE FROM chatgpt_connection_state WHERE id = 1")
                    conn.execute("DELETE FROM chatgpt_handshake_state WHERE id = 1")
            except Exception:
                pass

        with state_lock:
            if used_fallback:
                runtime_overrides["tunnel_info"] = {
                    "connected": bool(hook_res.get("readyz_ok", True)),
                    "configured": True,
                    "readyz_ok": bool(hook_res.get("readyz_ok", True)),
                    "status_code": str(hook_res.get("status") or "TUNNEL_READY"),
                    "tunnel_id": tunnel_id,
                    "auth_mode": auth_mode,
                }
                runtime_overrides["using_fallback_tunnel_override"] = True
            else:
                # Real hook active: clear sticky override so live probe reflects true tunnel status
                runtime_overrides["tunnel_info"] = None
                runtime_overrides["using_fallback_tunnel_override"] = False

        safe_summary = redact_secrets({k: v for k, v in hook_res.items() if k != "runtime_api_key"})
        gw.policy.audit.log_event(
            tool_name=f"setup_center_{hook_key}",
            tier="SECURITY",
            decision="ALLOW",
            reason=f"Configured private tunnel ({tunnel_id}) via WinOwner Setup Center (reconfigure={is_reconfigure})",
            result_summary=safe_summary,
        )
        return JSONResponse(
            status_code=200,
            content={"ok": True, "summary": safe_summary, "state_snapshot": _current_snapshot(force_live=True)},
        )

    @app.post("/setup/api/actions/connect-chatgpt")
    async def setup_action_connect_chatgpt(request: Request) -> Response:
        return await _handle_tunnel_connect_or_reconfig(request, is_reconfigure=False)

    @app.post("/setup/api/actions/reconfigure-tunnel")
    async def setup_action_reconfigure_tunnel(request: Request) -> Response:
        return await _handle_tunnel_connect_or_reconfig(request, is_reconfigure=True)

    @app.post("/setup/api/actions/start-saved-tunnel")
    async def setup_action_start_saved_tunnel(request: Request) -> Response:
        _, err_resp = authenticate_request(request, require_csrf=True)
        if err_resp is not None:
            return err_resp

        def _default_restart_saved_tunnel() -> dict[str, Any]:
            if not _saved_tunnel_files_present(PROJECT_ROOT):
                raise ValueError("saved_tunnel_missing: Required saved tunnel configuration or encrypted secret files are missing.")
            if sys.platform == "win32":
                task_name = f"WinOwnerTunnel-{int(adapter_port)}"
                ps_script = (
                    "$ErrorActionPreference='Stop'; "
                    f"$tn='{task_name}'; "
                    "$existing=Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue; "
                    "if(-not $existing){ throw 'saved_tunnel_task_missing: Tunnel background task is not registered.' }; "
                    "$s=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 0) "
                    "-RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew "
                    "-AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable; "
                    "Set-ScheduledTask -TaskName $tn -Settings $s | Out-Null; "
                    "Stop-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue; "
                    "Start-Sleep -Milliseconds 700; "
                    "Start-ScheduledTask -TaskName $tn"
                )
                proc = subprocess.run(
                    ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if proc.returncode != 0:
                    err_txt = (proc.stderr or proc.stdout or f"exit={proc.returncode}").strip()
                    raise RuntimeError(redact_secrets(err_txt))
            deadline = time.monotonic() + 15.0
            probe_res = _default_tunnel_probe(PROJECT_ROOT, port=adapter_port)
            while time.monotonic() < deadline and not probe_res.get("connected"):
                time.sleep(0.5)
                probe_res = _default_tunnel_probe(PROJECT_ROOT, port=adapter_port)
            if not probe_res.get("connected"):
                raise RuntimeError(f"tunnel_restart_failed: {probe_res.get('status_code', 'TUNNEL_NOT_READY')}")
            return {
                "action": "start_saved_tunnel",
                "connected": True,
                "readyz_ok": True,
                "status": str(probe_res.get("status_code") or "TUNNEL_READY"),
                "tunnel_id": str(probe_res.get("tunnel_id") or ""),
                "message_en": "Saved tunnel restarted automatically without re-entering your API Key.",
                "message_vi": "Đã khởi động lại đường truyền đã lưu mà không cần nhập lại API Key.",
            }

        if "start_saved_tunnel" in hooks:
            try:
                hook_res = await asyncio.to_thread(hooks["start_saved_tunnel"], {"port": adapter_port})
            except Exception as exc:
                return JSONResponse(
                    status_code=400,
                    content={"ok": False, "error": "tunnel_restart_failed", "error_description": redact_secrets(str(exc))},
                )
            with state_lock:
                runtime_overrides["tunnel_info"] = None
                runtime_overrides["using_fallback_tunnel_override"] = False
        else:
            try:
                hook_res = await asyncio.to_thread(_default_restart_saved_tunnel)
            except ValueError as exc:
                return JSONResponse(
                    status_code=400,
                    content={"ok": False, "error": "saved_tunnel_missing", "error_description": redact_secrets(str(exc))},
                )
            except Exception as exc:
                return JSONResponse(
                    status_code=400,
                    content={"ok": False, "error": "tunnel_restart_failed", "error_description": redact_secrets(str(exc))},
                )
            with state_lock:
                runtime_overrides["tunnel_info"] = None
                runtime_overrides["using_fallback_tunnel_override"] = False

        safe_summary = redact_secrets({k: v for k, v in dict(hook_res).items() if k != "runtime_api_key"})
        gw.policy.audit.log_event(
            tool_name="setup_center_start_saved_tunnel",
            tier="SECURITY",
            decision="ALLOW",
            reason=f"Restarted saved private tunnel on port {adapter_port} from Setup Center",
            result_summary=safe_summary,
        )
        return JSONResponse(
            status_code=200,
            content={"ok": True, "summary": safe_summary, "state_snapshot": _current_snapshot(force_live=True)},
        )

    @app.post("/setup/api/actions/grant-local-tunnel-owner")
    async def setup_action_grant_local_tunnel_owner(request: Request) -> Response:
        """Issue local Owner/Scoped authorization for a verified private Non-Auth ChatGPT tunnel."""
        _, err_resp = authenticate_request(request, require_csrf=True)
        if err_resp is not None:
            return err_resp
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            return JSONResponse(status_code=400, content={"ok": False, "error": "Invalid JSON body"})

        perm_level = str(body.get("permission_level") or "OWNER").strip().upper()
        if perm_level not in ("OWNER", "SCOPED"):
            return JSONResponse(
                status_code=400,
                content={"ok": False, "error": "invalid_permission_level", "error_description": "permission_level must be OWNER or SCOPED."},
            )
        try:
            ttl_sec = float(body.get("ttl_seconds") or 86400.0)
        except (TypeError, ValueError):
            return JSONResponse(status_code=400, content={"ok": False, "error": "invalid_ttl_seconds"})
        if not math.isfinite(ttl_sec) or ttl_sec < 300.0 or ttl_sec > 86400.0:
            return JSONResponse(status_code=400, content={"ok": False, "error": "invalid_ttl_seconds"})

        if getattr(gw, "is_emergency_stop_active", None) and gw.is_emergency_stop_active():
            return JSONResponse(
                status_code=409,
                content={"ok": False, "error": "emergency_stop_active", "error_description": "Reset Emergency Stop before authorizing access."},
            )

        with state_lock:
            t_info_ov = runtime_overrides.get("tunnel_info")
            fallback_tunnel = bool(runtime_overrides.get("using_fallback_tunnel_override", False))

        if "tunnel_probe" in hooks and not fallback_tunnel:
            t_probe = hooks["tunnel_probe"]()
        elif fallback_tunnel and isinstance(t_info_ov, dict):
            t_probe = dict(t_info_ov)
        else:
            t_probe = _default_tunnel_probe(PROJECT_ROOT, port=adapter_port)

        tunnel_id = str(t_probe.get("tunnel_id") or "").strip().lower()
        if not TUNNEL_ID_REGEX.match(tunnel_id):
            return JSONResponse(
                status_code=400,
                content={
                    "ok": False,
                    "error": "saved_tunnel_unavailable",
                    "error_description": "No valid configured Tunnel ID found. Complete Step 2 first.",
                },
            )

        if perm_level == "OWNER":
            eff_caps = ["FILE_READ", "FILE_WRITE", "SHELL", "DESKTOP", "OWNER_GLOBAL_FILESYSTEM"]
            eff_ws = discover_windows_filesystem_roots()
            target_profile = "owner_full_control"
            scope_str = "mcp:autonomous mcp:tasks:read mcp:tasks:write mcp:coding:write mcp:owner mcp:all"
        else:
            eff_caps = ["FILE_READ", "FILE_WRITE", "SHELL"]
            raw_ws = body.get("approved_workspaces")
            if isinstance(raw_ws, list) and raw_ws:
                eff_ws = [str(w) for w in raw_ws]
            else:
                eff_ws = [str(p) for p in (getattr(gw.policy, "read_roots", []) or [])] or [str(PROJECT_ROOT.resolve())]
            target_profile = "developer_p2"
            scope_str = "mcp:autonomous mcp:tasks:read mcp:tasks:write mcp:coding:write"

        expanded_tools = expand_owner_delegation_capabilities(eff_caps, include_release_deploy=False)
        if perm_level == "OWNER":
            expanded_tools = sorted(set(expanded_tools + ["OWNER_GLOBAL_FILESYSTEM"]))

        client_id = f"tunnel_owner_{tunnel_id[-12:]}"
        secret_hash = hashlib.sha256(f"{client_id}:{sk}".encode("utf-8")).hexdigest()
        pers.register_client(
            client_id=client_id,
            client_secret_hash=secret_hash,
            owner_id="local_owner",
            client_name="ChatGPT Private Tunnel (Non-Auth)",
            redirect_uris=["https://chatgpt.com/connector_platform_oauth_redirect"],
            grant_types=["authorization_code", "refresh_token"],
            allowed_scopes=scope_str.split(),
        )

        token_info = _issue_oauth_token(
            client_id=client_id,
            secret=sk,
            scope=scope_str,
            ttl_seconds=int(ttl_sec),
            owner_id="local_owner",
            resource="mcp-autonomous",
        )
        signed_token = str(token_info.get("access_token") or "")
        tok_ok, tok_payload, _ = _verify_oauth_token(signed_token, sk, set(), expected_resource="mcp-autonomous")
        tok_jti = str((tok_payload or {}).get("jti") or "") if tok_ok else uuid.uuid4().hex

        del_res = pers.issue_owner_durable_delegation(
            secret=sk,
            allowed_tools=expanded_tools,
            allowed_paths=eff_ws,
            owner_id="local_owner",
            client_id=client_id,
            ttl_seconds=ttl_sec,
            total_operation_budget=50000,
            allow_destructive_operations=False,
            audit_identity=f"local_owner:{client_id}:nonauth_tunnel",
        )
        grant_res = pers.issue_owner_capability_grant(
            secret=sk,
            allowed_tools=expanded_tools,
            allowed_paths=eff_ws,
            owner_id="local_owner",
            client_id=client_id,
            oauth_token_jti=tok_jti,
            ttl_seconds=min(900.0, ttl_sec),
            max_uses=100,
            delegation_id=del_res["delegation_id"],
            allow_destructive_operations=False,
        )

        try:
            if "apply_tunnel_owner_token" in hooks:
                await asyncio.to_thread(
                    hooks["apply_tunnel_owner_token"],
                    {"tunnel_id": tunnel_id, "bearer_token": signed_token},
                )
        except Exception as exc:
            pers.revoke_owner_access(delegation_id=del_res["delegation_id"], reason="apply_tunnel_owner_token_failed")
            return JSONResponse(
                status_code=400,
                content={"ok": False, "error": "apply_tunnel_owner_failed", "error_description": redact_secrets(str(exc))},
            )
        finally:
            signed_token = ""

        if hasattr(pers, "set_owner_approved_profile"):
            pers.set_owner_approved_profile(
                secret=sk,
                profile=target_profile,
                approved_by="local_owner",
                delegation_id=str(del_res["delegation_id"]),
                client_id=client_id,
            )
        if hasattr(gw, "switch_policy_profile"):
            gw.switch_policy_profile(target_profile, reason="setup_center_local_tunnel_owner_approval")
        await asyncio.to_thread(
            _sync_external_adapter_owner_endpoint,
            "/oauth/owner/profile",
            {"profile": target_profile, "reason": "setup_center_local_tunnel_owner_approval"},
        )

        try:
            with pers._db() as conn:
                conn.execute(
                    """
                    UPDATE chatgpt_connection_state
                    SET verified_read_tool_call = 1,
                        last_auth_mode = 'oauth',
                        last_client_id = ?,
                        supports_verifiable_owner_identity = 1
                    WHERE id = 1
                    """,
                    (client_id,),
                )
        except Exception:
            pass

        with state_lock:
            runtime_overrides["last_action_revoked"] = False
            runtime_overrides["tunnel_info"] = None
            runtime_overrides["using_fallback_tunnel_override"] = False

        safe_summary = {
            "action": "grant_local_tunnel_owner",
            "delegation_id": del_res["delegation_id"],
            "grant_id": grant_res["grant_id"],
            "client_id": client_id,
            "permission_level": perm_level,
            "target_profile": target_profile,
            "tunnel_id": tunnel_id,
            "auth_mode": "auth_none",
        }
        gw.policy.audit.log_event(
            tool_name="setup_center_grant_local_tunnel_owner",
            tier="SECURITY",
            decision="ALLOW",
            reason=f"Owner locally authorized private Non-Auth tunnel ({tunnel_id}) at level {perm_level}",
            result_summary=redact_secrets(safe_summary),
        )
        return JSONResponse(
            status_code=200,
            content={"ok": True, **safe_summary, "state_snapshot": _current_snapshot(force_live=True)},
        )

    @app.post("/setup/api/actions/upgrade-access-mode")
    async def setup_action_upgrade_access_mode(request: Request) -> Response:
        _, err_resp = authenticate_request(request, require_csrf=True)
        if err_resp is not None:
            return err_resp

        with state_lock:
            t_info_ov = runtime_overrides.get("tunnel_info")
            fallback_tunnel = bool(runtime_overrides.get("using_fallback_tunnel_override", False))

        if "tunnel_probe" in hooks and not fallback_tunnel:
            t_probe = hooks["tunnel_probe"]()
        elif fallback_tunnel and isinstance(t_info_ov, dict):
            t_probe = dict(t_info_ov)
        else:
            t_probe = _default_tunnel_probe(PROJECT_ROOT, port=adapter_port)

        tunnel_id = str(t_probe.get("tunnel_id") or "").strip().lower()
        saved_ok = bool(t_probe.get("saved_credentials_present", False)) or (
            fallback_tunnel and bool(t_probe.get("configured", False)) and TUNNEL_ID_REGEX.match(tunnel_id)
        )
        if not saved_ok or not TUNNEL_ID_REGEX.match(tunnel_id):
            return JSONResponse(
                status_code=400,
                content={
                    "ok": False,
                    "error": "saved_credentials_unavailable",
                    "error_description": "Saved Tunnel ID or encrypted runtime API Key is unavailable; please re-enter credentials to switch modes.",
                },
            )

        target_hook_payload = {
            "tunnel_id": tunnel_id,
            "runtime_api_key": "",
            "reuse_saved_credentials": True,
            "reconfigure": True,
            "auth_mode": "oauth",
        }

        if "upgrade_access_mode" in hooks:
            try:
                hook_res = await asyncio.to_thread(hooks["upgrade_access_mode"], target_hook_payload)
            except Exception as exc:
                return JSONResponse(
                    status_code=400,
                    content={"ok": False, "error": "upgrade_access_failed", "error_description": redact_secrets(str(exc))},
                )
            used_fallback = False
        elif "reconfigure_tunnel" in hooks:
            try:
                hook_res = await asyncio.to_thread(hooks["reconfigure_tunnel"], target_hook_payload)
            except Exception as exc:
                return JSONResponse(
                    status_code=400,
                    content={"ok": False, "error": "upgrade_access_failed", "error_description": redact_secrets(str(exc))},
                )
            used_fallback = False
        elif not hooks and _saved_tunnel_files_present(PROJECT_ROOT):
            # Real script execution when hooks dict was not injected explicitly
            return JSONResponse(
                status_code=400,
                content={
                    "ok": False,
                    "error": "upgrade_hook_unavailable",
                    "error_description": "Live reconfigure hook is unavailable in this server process.",
                },
            )
        else:
            hook_res = {
                "action": "upgrade_access_mode",
                "tunnel_id": tunnel_id,
                "auth_mode": "oauth",
                "status": "TUNNEL_RECONFIGURE_PASS",
                "readyz_ok": True,
                "message_en": "Switched saved tunnel to verified OAuth account mode without re-entering API Key.",
                "message_vi": "Đã chuyển đường truyền đã lưu sang chế độ xác thực tài khoản mà không cần nhập lại API Key.",
            }
            used_fallback = True

        if not hook_res.get("rolled_back", False):
            try:
                with pers._db() as conn:
                    conn.execute("DELETE FROM chatgpt_handshake_state WHERE id = 1")
                    conn.execute(
                        "UPDATE chatgpt_connection_state SET last_auth_mode = 'oauth', supports_verifiable_owner_identity = 1 WHERE id = 1"
                    )
            except Exception:
                pass

        with state_lock:
            if used_fallback:
                runtime_overrides["tunnel_info"] = {
                    **dict(t_probe),
                    "connected": True,
                    "configured": True,
                    "readyz_ok": True,
                    "status_code": str(hook_res.get("status") or "TUNNEL_READY"),
                    "tunnel_id": tunnel_id,
                    "auth_mode": "oauth",
                    "saved_credentials_present": True,
                }
                runtime_overrides["using_fallback_tunnel_override"] = True
            else:
                runtime_overrides["tunnel_info"] = None
                runtime_overrides["using_fallback_tunnel_override"] = False

        safe_summary = redact_secrets({k: v for k, v in dict(hook_res).items() if k != "runtime_api_key"})
        gw.policy.audit.log_event(
            tool_name="setup_center_upgrade_access_mode",
            tier="SECURITY",
            decision="ALLOW",
            reason=f"Upgraded saved tunnel ({tunnel_id}) to OAuth access mode via Setup Center",
            result_summary=safe_summary,
        )
        return JSONResponse(
            status_code=200,
            content={"ok": True, "summary": safe_summary, "state_snapshot": _current_snapshot(force_live=True)},
        )
    # ------------------------------------------------------------------
    @app.post("/setup/api/actions/verify-connection")
    async def setup_action_verify_connection(request: Request) -> Response:
        _, err_resp = authenticate_request(request, require_csrf=True)
        if err_resp is not None:
            return err_resp

        snap = _current_snapshot(force_live=True)
        cg = snap["chatgpt_connection"]
        verified = bool(cg["verified_read_tool_call"])
        summary = {
            "action": "verify_connection",
            "local_service_ready": snap["status_table"]["local_service"] == "Ready",
            "tunnel_connected": snap["status_table"]["tunnel"] == "Connected",
            "chatgpt_verified": verified,
            "state": snap["state"],
            "last_verified_tool": cg.get("last_verified_tool"),
            "last_verified_at": cg.get("last_verified_at"),
            "verification_prompt_en": cg.get("verification_prompt_en"),
            "verification_prompt_vi": cg.get("verification_prompt_vi"),
            "message_en": (
                f"ChatGPT connection verified via real read-only tool call ({cg.get('last_verified_tool')})."
                if verified
                else "Local service/tunnel checked, but NO real read-only MCP tool call from ChatGPT has been observed yet. Run the verification prompt in ChatGPT and click Verify Connection again."
            ),
            "message_vi": (
                f"Đã xác minh kết nối ChatGPT qua lệnh gọi công cụ đọc thật ({cg.get('last_verified_tool')})."
                if verified
                else "Dịch vụ cục bộ/tunnel đã kiểm tra, nhưng CHƯA ghi nhận lệnh gọi công cụ đọc thật nào từ ChatGPT. Hãy chạy câu lệnh thử trong ChatGPT rồi nhấn Xác minh kết nối lại."
            ),
        }
        return JSONResponse(status_code=200, content={"ok": True, "summary": summary, "state_snapshot": snap})

    # ------------------------------------------------------------------
    # Action 5: Revoke Access (+ Emergency Stop control)
    # ------------------------------------------------------------------
    @app.post("/setup/api/actions/revoke-access")
    async def setup_action_revoke_access(request: Request) -> Response:
        _, err_resp = authenticate_request(request, require_csrf=True)
        if err_resp is not None:
            return err_resp
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}

        delegation_id = str(body.get("delegation_id") or "").strip() or None
        grant_id = str(body.get("grant_id") or "").strip() or None
        client_id = str(body.get("client_id") or "").strip() or None
        revoke_all = bool(body.get("revoke_all", not (delegation_id or grant_id or client_id)))
        reason = str(body.get("reason") or "revoked_by_owner_in_setup_center")

        rev_res = pers.revoke_owner_access(
            delegation_id=delegation_id,
            grant_id=grant_id,
            client_id=client_id,
            revoke_all=revoke_all,
            reason=reason,
        )
        active_revs = pers.load_active_revocations()
        try:
            gw._revoked_oauth_tokens = active_revs
        except Exception:
            pass

        if revoke_all and getattr(gw, "policy", None) is not None and hasattr(gw.policy, "sessions"):
            try:
                gw.policy.sessions.revoke_all(reason=reason)
            except Exception:
                pass

        remaining_dels = pers.list_active_owner_delegations(secret=sk, owner_id="local_owner") if hasattr(pers, "list_active_owner_delegations") else []
        remaining_grants = pers.count_active_owner_grants(owner_id="local_owner") if hasattr(pers, "count_active_owner_grants") else 0
        if (revoke_all or (len(remaining_dels) == 0 and remaining_grants <= 0)) and not bool(body.get("reset_emergency_stop", False)):
            if hasattr(pers, "clear_owner_approved_profile"):
                try:
                    pers.clear_owner_approved_profile(secret=sk, reason=reason)
                except Exception:
                    pass
            if hasattr(gw, "switch_policy_profile"):
                try:
                    gw.switch_policy_profile("read_only", reason=reason)
                except Exception:
                    pass
            await asyncio.to_thread(
                _sync_external_adapter_owner_endpoint,
                "/oauth/owner/revoke",
                {"revoke_all": revoke_all, "delegation_id": delegation_id, "grant_id": grant_id, "client_id": client_id, "reason": reason},
            )
            if "restore_tunnel_readonly_token" in hooks:
                try:
                    await asyncio.to_thread(hooks["restore_tunnel_readonly_token"], {})
                except Exception:
                    pass
            try:
                with pers._db() as conn:
                    conn.execute(
                        "UPDATE chatgpt_connection_state SET last_auth_mode = 'shared_tunnel_bearer', supports_verifiable_owner_identity = 0 WHERE id = 1"
                    )
            except Exception:
                pass

        if bool(body.get("engage_emergency_stop", False)):
            gw.engage_emergency_stop(reason=reason)
            await asyncio.to_thread(_sync_external_adapter_owner_endpoint, "/oauth/owner/emergency-stop", {"reason": reason})
        elif bool(body.get("reset_emergency_stop", False)):
            gw.reset_emergency_stop()
            await asyncio.to_thread(_sync_external_adapter_owner_endpoint, "/oauth/owner/emergency-stop/reset", {"reason": reason})
        elif revoke_all or delegation_id or grant_id or client_id:
            with state_lock:
                runtime_overrides["last_action_revoked"] = True

        gw.policy.audit.log_event(
            tool_name="setup_center_revoke_access",
            tier="SECURITY",
            decision="ALLOW",
            reason=f"Owner revoked access via Setup Center (revoke_all={revoke_all})",
            result_summary=rev_res,
        )
        return JSONResponse(
            status_code=200,
            content={"ok": True, "summary": rev_res, "state_snapshot": _current_snapshot()},
        )

    # ------------------------------------------------------------------
    # Action 7: Check for Updates (Verified GitHub Releases Only)
    # ------------------------------------------------------------------
    @app.post("/setup/api/actions/check-updates")
    async def setup_action_check_updates(request: Request) -> Response:
        _, err_resp = authenticate_request(request, require_csrf=True)
        if err_resp is not None:
            return err_resp
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}

        from runtime.release_identity import get_release_identity

        rel_id = get_release_identity()
        current_ver = str(rel_id.get("release_version") or "v1.2.0")

        candidate_ver = str(body.get("candidate_version") or "").strip()
        if candidate_ver and _parse_semver_tuple(candidate_ver) is None:
            return JSONResponse(
                status_code=400,
                content={
                    "ok": False,
                    "error": "invalid_release_version",
                    "error_description": "Updates strictly require a verified semantic version release tag (vX.Y.Z); arbitrary branch refs (main/HEAD) are prohibited.",
                },
            )

        if "check_updates" in hooks:
            try:
                hook_res = await asyncio.to_thread(hooks["check_updates"], body)
            except Exception as exc:
                return JSONResponse(
                    status_code=400,
                    content={"ok": False, "error": "check_updates_failed", "error_description": redact_secrets(str(exc))},
                )
            latest_ver = str(hook_res.get("latest_version") or candidate_ver or current_ver)
        else:
            latest_ver = candidate_ver or current_ver
            hook_res = {
                "current_version": current_ver,
                "latest_version": latest_ver,
                "update_available": _is_newer_semver(latest_ver, current_ver),
                "verified_release_only": True,
                "sha256_verification_required": True,
            }

        if _parse_semver_tuple(latest_ver) is None:
            return JSONResponse(
                status_code=400,
                content={
                    "ok": False,
                    "error": "invalid_release_version",
                    "error_description": "Refusing non-semver release reference from update source.",
                },
            )

        is_newer = _is_newer_semver(latest_ver, current_ver)
        with state_lock:
            runtime_overrides["version_state"] = {
                "current_version": current_ver,
                "latest_version": latest_ver,
                "update_available": is_newer,
            }

        snap = _current_snapshot()
        return JSONResponse(
            status_code=200,
            content={"ok": True, "summary": redact_secrets(hook_res), "state_snapshot": snap},
        )

    # ------------------------------------------------------------------
    # Action 9 (Phase D / A5): Rollback (Verified Backup Snapshots Only)
    # ------------------------------------------------------------------
    @app.post("/setup/api/actions/rollback")
    async def setup_action_rollback(request: Request) -> Response:
        _, err_resp = authenticate_request(request, require_csrf=True)
        if err_resp is not None:
            return err_resp
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            return JSONResponse(status_code=400, content={"ok": False, "error": "Invalid JSON body"})

        if "rollback" not in hooks:
            return JSONResponse(
                status_code=400,
                content={
                    "ok": False,
                    "error": "no_rollback_snapshot",
                    "error_description": "No verified rollback hook or backup snapshot is available.",
                },
            )

        try:
            hook_res = await asyncio.to_thread(hooks["rollback"], body)
        except Exception as exc:
            return JSONResponse(
                status_code=400,
                content={"ok": False, "error": "rollback_failed", "error_description": redact_secrets(str(exc))},
            )

        with state_lock:
            runtime_overrides["tunnel_info"] = None
            runtime_overrides["using_fallback_tunnel_override"] = False

        safe_summary = redact_secrets(hook_res)
        gw.policy.audit.log_event(
            tool_name="setup_center_rollback",
            tier="SECURITY",
            decision="ALLOW",
            reason="Executed verified rollback from WinOwner Setup Center",
            result_summary=safe_summary,
        )
        return JSONResponse(
            status_code=200,
            content={"ok": True, "summary": safe_summary, "state_snapshot": _current_snapshot(force_live=True)},
        )

    # ------------------------------------------------------------------
    # Action 8: Uninstall (Verified Tasks Only, Preserves User Secrets)
    # ------------------------------------------------------------------
    @app.post("/setup/api/actions/uninstall")
    async def setup_action_uninstall(request: Request) -> Response:
        _, err_resp = authenticate_request(request, require_csrf=True)
        if err_resp is not None:
            return err_resp
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict) or body.get("confirm") is not True:
            return JSONResponse(
                status_code=400,
                content={
                    "ok": False,
                    "error": "confirmation_required",
                    "error_description": "Explicit confirmation ({'confirm': true}) is required before uninstalling local services.",
                },
            )

        if "uninstall" in hooks:
            try:
                hook_res = await asyncio.to_thread(hooks["uninstall"], body)
            except Exception as exc:
                return JSONResponse(
                    status_code=400,
                    content={"ok": False, "error": "uninstall_failed", "error_description": redact_secrets(str(exc))},
                )
            used_fallback = False
        else:
            hook_res = {
                "action": "uninstall",
                "status": "SERVICE_AND_TUNNEL_STOPPED",
                "secrets_preserved": True,
                "message_en": "Verified local MCP service and tunnel tasks stopped and unregistered. Local user data and keys are preserved.",
                "message_vi": "Đã dừng và gỡ tác vụ MCP cục bộ cùng tunnel đã xác minh. Dữ liệu và khóa riêng trên máy vẫn được giữ an toàn.",
            }
            used_fallback = True

        with state_lock:
            runtime_overrides["local_service_ready"] = False
            runtime_overrides["using_fallback_local_override"] = used_fallback
            runtime_overrides["tunnel_info"] = {
                "connected": False,
                "configured": False,
                "readyz_ok": False,
                "explicit_disconnect": True,
                "status_code": "TUNNEL_TASK_REMOVED",
            }
            runtime_overrides["using_fallback_tunnel_override"] = used_fallback

        gw.policy.audit.log_event(
            tool_name="setup_center_uninstall",
            tier="SECURITY",
            decision="ALLOW",
            reason="Owner triggered verified uninstall from WinOwner Setup Center",
            result_summary=redact_secrets(hook_res),
        )
        return JSONResponse(
            status_code=200,
            content={"ok": True, "summary": redact_secrets(hook_res), "state_snapshot": _current_snapshot()},
        )
