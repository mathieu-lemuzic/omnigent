"""Per-user personal access tokens for git hosts.

A user saves one token per supported git host (today only ``github.com``). Rows
live in the shared credential store under ``provider="git-tokens"`` with the host
as ``account_id``, so no schema change is needed and the secret is encrypted at
rest by the store's cipher. Only the host credential broker hands a token back
out (as a fallback when the owner has no GitHub App connection); list/status
views are metadata only. See ``designs/CREDENTIAL_STORE.md``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from omnigent.stores.credential_store.secret_cipher import SecretCipher
from omnigent.stores.credential_store.sqlalchemy_store import CredentialStore

GIT_TOKENS_PROVIDER = "git-tokens"

#: Hosts a personal token can be saved for. The host credential broker only
#: serves github.com today.
SUPPORTED_GIT_HOSTS = ("github.com",)

_DEFAULT_USERNAME = "x-access-token"
_MAX_TOKEN_LEN = 4096
_MAX_FIELD_LEN = 128


def normalize_git_host(host: str) -> str:
    """Return *host* lowercased and trimmed.

    :raises ValueError: if it isn't a supported host.
    """
    normalized = host.strip().lower()
    if normalized not in SUPPORTED_GIT_HOSTS:
        raise ValueError(f"host must be one of: {', '.join(SUPPORTED_GIT_HOSTS)}")
    return normalized


@dataclass(frozen=True)
class GitTokenInfo:
    """Non-secret view of a saved token."""

    host: str
    label: str
    username: str
    updated_at: int


class GitTokenStore:
    """Per-user, per-host git tokens over the shared credential store.

    :param storage_location: SQLAlchemy database URI (shares the pool).
    :param secret_cipher: Cipher for the token at rest.
    """

    def __init__(self, storage_location: str, secret_cipher: SecretCipher) -> None:
        self._store = CredentialStore(storage_location, secret_cipher)

    def put(
        self,
        user_id: str,
        host: str,
        *,
        token: str,
        label: str = "",
        username: str = "",
    ) -> GitTokenInfo:
        """Create or replace the user's token for *host*.

        :raises ValueError: on an unsupported host or an empty/oversized/multiline value.
        """
        host = normalize_git_host(host)
        token = token.strip()
        label = label.strip()
        username = username.strip() or _DEFAULT_USERNAME
        if not token or len(token) > _MAX_TOKEN_LEN or re.search(r"\s", token):
            raise ValueError("token must be a single non-empty value")
        if len(label) > _MAX_FIELD_LEN or len(username) > _MAX_FIELD_LEN:
            raise ValueError("label and username must be at most 128 characters")
        if re.search(r"[\x00-\x1f\x7f:]", username):
            raise ValueError("username must not contain control characters or ':'")
        conn = self._store.upsert(
            user_id,
            GIT_TOKENS_PROVIDER,
            secret={"token": token},
            metadata={"label": label, "username": username},
            account_id=host,
        )
        return self._info(conn.account_id, conn.metadata, conn.updated_at)

    def list_for_user(self, user_id: str) -> list[GitTokenInfo]:
        """The user's saved tokens (metadata only), sorted by host."""
        rows = [c for c in self._store.list_for_user(user_id) if c.provider == GIT_TOKENS_PROVIDER]
        return sorted(
            (self._info(c.account_id, c.metadata, c.updated_at) for c in rows),
            key=lambda info: info.host,
        )

    def delete(self, user_id: str, host: str) -> bool:
        """Remove the user's token for *host*. ``True`` if a row went."""
        return self._store.delete(
            user_id, GIT_TOKENS_PROVIDER, account_id=normalize_git_host(host)
        )

    def get_credential(self, user_id: str, host: str) -> dict[str, str] | None:
        """Return ``{username, token}`` for *host*, else ``None``."""
        try:
            host = normalize_git_host(host)
        except ValueError:
            return None
        conn = self._store.get(user_id, GIT_TOKENS_PROVIDER, account_id=host, with_secret=True)
        token = (conn.secret or {}).get("token") if conn is not None else None
        if conn is None or not token:
            return None
        return {
            "username": str(conn.metadata.get("username") or _DEFAULT_USERNAME),
            "token": str(token),
        }

    @staticmethod
    def _info(host: str, metadata: dict, updated_at: int) -> GitTokenInfo:
        return GitTokenInfo(
            host=host,
            label=str(metadata.get("label") or ""),
            username=str(metadata.get("username") or _DEFAULT_USERNAME),
            updated_at=updated_at,
        )
