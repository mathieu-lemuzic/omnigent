"""Azure Key Vault-backed :class:`SecretCipher` for deployments on Azure.

A parallel implementation of the same ``SecretCipher`` port as
:class:`KmsSecretCipher` and :class:`VaultSecretCipher`. Key Vault RSA keys cannot
bind additional authenticated data, so this backend uses envelope encryption: each
secret is sealed locally with a fresh AES-256-GCM data key whose AAD is the row
identity — ``(workspace_id, user_id, provider, account_id)`` — and only that data key
is wrapped by the Key Vault key (``RSA-OAEP-256``). The key material never leaves Key
Vault, a ciphertext only opens under the *same* identity, and there is no size limit
on the secret.

Each ciphertext carries the *versioned* key id that wrapped its data key, so key
rotation keeps old rows readable, and :meth:`AzureKeyVaultSecretCipher.decrypt`
rejects a ciphertext written under a different vault or key name as a store-wide
misconfiguration before calling Key Vault (mirroring the Vault Transit backend).

Wrong identity / corrupt ciphertext ⇒ ``decrypt`` returns ``None`` (reconnect).
Operational failures (access denied, unreachable vault, repointed key) raise.
Selected with ``OMNIGENT_CREDENTIAL_CIPHER=azurekv`` and
``OMNIGENT_CREDENTIAL_AZURE_KEY_ID``; authentication uses ``DefaultAzureCredential``
(a managed identity needs the *Key Vault Crypto User* role on the key).
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import os
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from omnigent.stores.credential_store.secret_cipher import SecretContext

_logger = logging.getLogger(__name__)

#: Key Vault key identifier (``https://<vault>.vault.azure.net/keys/<name>``, with an
#: optional ``/<version>``) of the RSA key that wraps the data keys. Unset ⇒ the Azure
#: Key Vault cipher is not selected.
CREDENTIAL_AZURE_KEY_ENV_VAR = "OMNIGENT_CREDENTIAL_AZURE_KEY_ID"

_ENVELOPE_PREFIX = "osazkv"
_WRAP_ALGORITHM = "RSA-OAEP-256"
_NONCE_BYTES = 12


def build_azure_keyvault_secret_cipher() -> AzureKeyVaultSecretCipher | None:
    """Construct the Azure Key Vault cipher from deployment config, or ``None``.

    Reads ``OMNIGENT_CREDENTIAL_AZURE_KEY_ID``. Unset ⇒ ``None`` — the backend is
    simply not selected. The Azure SDK is imported lazily on first use, so this only
    reads env and constructs.
    """
    key_id = os.environ.get(CREDENTIAL_AZURE_KEY_ENV_VAR, "").strip()
    return AzureKeyVaultSecretCipher(key_id) if key_id else None


def _aad(context: SecretContext) -> bytes:
    """Serialize the row identity as the AES-GCM AAD (sorted-key JSON, empties dropped)."""
    items = {k: v for k, v in context.items() if v != ""}
    return json.dumps(items, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _key_identity(key_id: str) -> tuple[str, str]:
    """Return ``(vault host, key name)`` of a Key Vault key id, ignoring any version."""
    parsed = urlparse(key_id)
    segments = [s for s in parsed.path.split("/") if s]
    name = segments[1] if len(segments) >= 2 and segments[0] == "keys" else ""
    return parsed.netloc.lower(), name


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def _unb64(data: str) -> bytes:
    return base64.urlsafe_b64decode(data.encode("ascii"))


class AzureKeyVaultSecretCipher:
    """:class:`SecretCipher` that wraps per-secret AES-GCM data keys in Azure Key Vault.

    :param key_id: Key Vault key identifier URL (version optional; the latest version
        wraps new secrets).
    :param client_factory: Optional ``key_id -> CryptographyClient`` factory (tests
        inject a fake); otherwise built lazily with ``DefaultAzureCredential``.
    """

    def __init__(self, key_id: str, *, client_factory: Callable[[str], Any] | None = None) -> None:
        self._key_id = key_id
        self._client_factory = client_factory
        self._credential: Any | None = None
        self._clients: dict[str, Any] = {}

    def _client(self, key_id: str) -> Any:
        client = self._clients.get(key_id)
        if client is None:
            if self._client_factory is not None:
                client = self._client_factory(key_id)
            else:
                try:
                    from azure.identity import DefaultAzureCredential
                    from azure.keyvault.keys.crypto import CryptographyClient
                except ImportError as exc:  # pragma: no cover - import guard
                    raise ImportError(
                        "The Azure Key Vault credential backend needs azure-keyvault-keys "
                        "and azure-identity. Install them with "
                        "`pip install 'omnigent[azure-keyvault]'`."
                    ) from exc

                if self._credential is None:
                    self._credential = DefaultAzureCredential()
                client = CryptographyClient(key_id, self._credential)
            self._clients[key_id] = client
        return client

    def encrypt(self, plaintext: str, *, context: SecretContext) -> str:
        data_key = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(_NONCE_BYTES)
        sealed = AESGCM(data_key).encrypt(nonce, plaintext.encode("utf-8"), _aad(context))
        wrapped = self._client(self._key_id).wrap_key(_WRAP_ALGORITHM, data_key)
        return ":".join(
            (
                _ENVELOPE_PREFIX,
                _b64(wrapped.key_id.encode("utf-8")),
                _b64(wrapped.encrypted_key),
                _b64(nonce + sealed),
            )
        )

    def decrypt(self, ciphertext: str, *, context: SecretContext) -> str | None:
        """Return the plaintext, or ``None`` when the ciphertext/identity is unusable.

        ``None`` (⇒ reconnect) only for per-row failures: an unrecognized envelope or
        an AES-GCM tag mismatch (wrong identity / corrupt). A ciphertext written under a
        different vault or key name raises before Key Vault is called, and Key Vault
        errors (access denied, throttling, unreachable) propagate — reading those as a
        per-user disconnect would hide a misconfiguration and overwrite recoverable data.
        """
        parts = ciphertext.split(":")
        if len(parts) != 4 or parts[0] != _ENVELOPE_PREFIX:
            return self._unreadable("not a recognized envelope")
        try:
            stored_key_id = _unb64(parts[1]).decode("utf-8")
            wrapped = _unb64(parts[2])
            blob = _unb64(parts[3])
        except (binascii.Error, ValueError):
            return self._unreadable("malformed envelope")
        if len(blob) <= _NONCE_BYTES:
            return self._unreadable("truncated ciphertext")

        if _key_identity(stored_key_id) != _key_identity(self._key_id):
            raise ValueError(
                f"azure key vault: ciphertext was written under key {stored_key_id!r} but "
                f"the configured key is {self._key_id!r} — refusing to read "
                f"({CREDENTIAL_AZURE_KEY_ENV_VAR} repointed?)"
            )
        try:
            data_key = self._client(stored_key_id).unwrap_key(_WRAP_ALGORITHM, wrapped).key
        except Exception as exc:
            # Key Vault rejects a malformed wrapped key with HTTP 400; that is per-row.
            if getattr(exc, "status_code", None) == 400:
                return self._unreadable(f"Key Vault rejected the wrapped key ({exc})")
            raise
        try:
            plaintext = AESGCM(data_key).decrypt(
                blob[:_NONCE_BYTES], blob[_NONCE_BYTES:], _aad(context)
            )
        except (InvalidTag, ValueError):
            return self._unreadable("wrong identity or corrupt ciphertext")
        return plaintext.decode("utf-8")

    @staticmethod
    def _unreadable(reason: str) -> None:
        _logger.warning(
            "azure key vault: could not decrypt (%s) — the affected integration will "
            "read as disconnected until reconnected",
            reason,
        )
        return
