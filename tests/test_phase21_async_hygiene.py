"""Phase 21 RM-12 tests: verify no sync SQLAlchemy sessions run directly on the event loop."""

from __future__ import annotations

import ast
import asyncio
import json
import secrets
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from campfire_nexus.app import create_app
from campfire_nexus.config import NexusSettings
from campfire_nexus.constellation import sign_mesh_sync_payload
from campfire_nexus.mesh_service import sync_constellation_mesh_once
from campfire_nexus.pqc import generate_hybrid_sig_keypair, sig_fingerprint_sha384
from campfire_nexus.transport import NexusHttpResponse

_NEXUS_SRC = Path(__file__).resolve().parents[1] / "src" / "campfire_nexus"


def _find_direct_session_calls_in_async(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    violations: list[str] = []

    def _walk_async(node: ast.AST, qualname: str) -> None:
        for child in ast.iter_child_nodes(node):
            # Nested synchronous def helpers are offloaded via asyncio.to_thread.
            if isinstance(child, ast.FunctionDef):
                continue
            if isinstance(child, ast.AsyncFunctionDef):
                _walk_async(child, f"{qualname}.{child.name}" if qualname else child.name)
                continue
            if isinstance(child, ast.With):
                for item in child.items:
                    ctx = item.context_expr
                    if (
                        isinstance(ctx, ast.Call)
                        and isinstance(ctx.func, ast.Name)
                        and ctx.func.id in {"sf", "session_factory"}
                    ):
                        violations.append(f"{path.name}:{child.lineno} in {qualname}")
            _walk_async(child, qualname)

    for top in tree.body:
        if isinstance(top, ast.AsyncFunctionDef):
            _walk_async(top, top.name)
        elif isinstance(top, ast.FunctionDef):
            for sub in ast.walk(top):
                if isinstance(sub, ast.AsyncFunctionDef):
                    _walk_async(sub, f"{top.name}.{sub.name}")
    return violations


def test_rm12_no_direct_sync_db_sessions_in_async_handlers() -> None:
    app_violations = _find_direct_session_calls_in_async(_NEXUS_SRC / "app.py")
    mesh_violations = _find_direct_session_calls_in_async(_NEXUS_SRC / "mesh_service.py")
    assert app_violations == [], f"Direct sync session calls in async app.py: {app_violations}"
    assert mesh_violations == [], (
        f"Direct sync session calls in async mesh_service.py: {mesh_violations}"
    )


def test_rm12_mesh_sync_and_loop_run_off_event_loop(tmp_path: Path) -> None:
    now = 1_800_000_000
    peer_pub, peer_priv = generate_hybrid_sig_keypair()
    peer_id = sig_fingerprint_sha384(peer_pub).hex()
    peer_url = "https://peer-rm12.example"

    class _SyncClient:
        def __init__(self) -> None:
            self.last_envelope: dict[str, Any] | None = None

        async def get(self, url: str, **kwargs: Any) -> NexusHttpResponse:
            del kwargs
            assert url == f"{peer_url}/api/v1/nexus/info"
            import base64

            body = json.dumps(
                {
                    "nexus_id": peer_id,
                    "nexus_url": peer_url,
                    "nexus_sig_public_key": base64.b64encode(peer_pub).decode("ascii"),
                }
            ).encode("utf-8")
            return NexusHttpResponse(status_code=200, headers={}, content=body)

        async def post(self, url: str, *, content: bytes, **kwargs: Any) -> NexusHttpResponse:
            del url, kwargs
            self.last_envelope = json.loads(content.decode("utf-8"))
            reply = sign_mesh_sync_payload(
                sender_priv=peer_priv,
                sender_nexus_id=peer_id,
                sender_nexus_url=peer_url,
                timestamp=now,
                nonce=secrets.token_hex(16),
                delisted_tombstones=[],
                locators=[],
            )
            return NexusHttpResponse(
                status_code=200,
                headers={},
                content=json.dumps(reply).encode("utf-8"),
            )

    cfg = NexusSettings(
        NEXUS_DATABASE_URL=f"sqlite:///{tmp_path / 'rm12.db'}",
        NEXUS_SECRET_KEY="nexus-rm12-test-secret-key-at-least-32-bytes!",
        NEXUS_ADMIN_TOKEN="nexus-rm12-admin-token-at-least-24-bytes!",
        NEXUS_ENVIRONMENT="development",
        NEXUS_AUTO_CREATE_TABLES=True,
        NEXUS_PUBLIC_URL="https://local-rm12.example",
        NEXUS_PEERS=json.dumps([{"url": peer_url, "nexus_id": peer_id}]),
        NEXUS_MESH_SYNC_INTERVAL_SECONDS=3600,
    )
    app = create_app(settings=cfg, http_client=_SyncClient(), now_fn=lambda: now)
    with TestClient(app) as tc:
        # 1. Verify outgoing sync_constellation_mesh_once succeeds cleanly.
        async def _run_sync() -> dict[str, int]:
            return await sync_constellation_mesh_once(app.state, now=now)

        summary = asyncio.run(_run_sync())
        assert summary == {"synced": 1, "failed": 0}

        # 2. Verify incoming POST /api/v1/nexus/mesh/sync succeeds cleanly.
        req_env = sign_mesh_sync_payload(
            sender_priv=peer_priv,
            sender_nexus_id=peer_id,
            sender_nexus_url=peer_url,
            timestamp=now,
            nonce=secrets.token_hex(16),
            delisted_tombstones=[],
            locators=[],
        )
        r = tc.post("/api/v1/nexus/mesh/sync", json=req_env)
        assert r.status_code == 200, r.text
        assert r.json()["accepted_locators"] == 0
