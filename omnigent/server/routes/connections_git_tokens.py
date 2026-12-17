"""Personal git-token routes: list / save / remove a per-host token.

Mounted under ``/v1`` as ``/v1/connections/git-tokens``. A signed-in user pastes
a personal access token so their managed sandboxes can clone and push private
repos when they have not connected the GitHub App. Responses never include token
material; the sandbox gets it through the launch-token broker
(``host_credentials``).
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from omnigent.connections.git_tokens import GitTokenInfo, GitTokenStore
from omnigent.server.auth import RESERVED_USER_LOCAL, AuthProvider
from omnigent.server.routes._auth_helpers import require_user


class GitTokenBody(BaseModel):
    """Request body for saving a token."""

    token: str
    label: str = ""
    username: str = ""


def _item(info: GitTokenInfo) -> dict[str, object]:
    return {
        "host": info.host,
        "label": info.label,
        "username": info.username,
        "updated_at": info.updated_at,
    }


def create_git_tokens_router(
    store: GitTokenStore, *, auth_provider: AuthProvider | None = None
) -> APIRouter:
    """Build the per-user git-token router.

    :param store: Per-user token persistence.
    :param auth_provider: Resolves the caller; ``None`` means single-user mode.
    """
    router = APIRouter()

    def _current_user(request: Request) -> str:
        user_id = require_user(request, auth_provider)
        return user_id if user_id is not None else RESERVED_USER_LOCAL

    @router.get("/connections/git-tokens")
    async def list_tokens(request: Request) -> dict[str, object]:
        """List the caller's saved tokens (metadata only)."""
        user_id = _current_user(request)
        tokens = await asyncio.to_thread(store.list_for_user, user_id)
        return {"tokens": [_item(t) for t in tokens]}

    @router.put("/connections/git-tokens/{host}")
    async def save_token(host: str, body: GitTokenBody, request: Request) -> dict[str, object]:
        """Create or replace the caller's token for *host*."""
        user_id = _current_user(request)
        try:
            info = await asyncio.to_thread(
                store.put,
                user_id,
                host,
                token=body.token,
                label=body.label,
                username=body.username,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return _item(info)

    @router.delete("/connections/git-tokens/{host}")
    async def delete_token(host: str, request: Request) -> dict[str, bool]:
        """Remove the caller's token for *host*."""
        user_id = _current_user(request)
        try:
            deleted = await asyncio.to_thread(store.delete, user_id, host)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"deleted": deleted}

    return router
