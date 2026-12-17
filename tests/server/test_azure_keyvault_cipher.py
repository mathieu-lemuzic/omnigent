"""``AzureKeyVaultSecretCipher`` against an in-memory fake Key Vault client."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from omnigent.stores.credential_store.azure_keyvault_cipher import (
    CREDENTIAL_AZURE_KEY_ENV_VAR,
    AzureKeyVaultSecretCipher,
)
from omnigent.stores.credential_store.secret_cipher import (
    CREDENTIAL_CIPHER_ENV_VAR,
    SecretCipher,
    build_secret_cipher,
)

KEY_URL = "https://vault-a.vault.azure.net/keys/omnigent-cred"
CTX_ALICE = {"workspace_id": "0", "user_id": "alice", "provider": "github", "account_id": ""}
CTX_BOB = {"workspace_id": "0", "user_id": "bob", "provider": "github", "account_id": ""}


class _FakeCryptographyClient:
    """Wraps by reversing the key; reports a versioned key id like Key Vault."""

    def __init__(self, key_id: str) -> None:
        self._key_id = key_id.rstrip("/")

    def wrap_key(self, algorithm: str, key: bytes) -> SimpleNamespace:
        assert algorithm == "RSA-OAEP-256"
        return SimpleNamespace(encrypted_key=key[::-1], key_id=f"{self._key_id}/v1")

    def unwrap_key(self, algorithm: str, encrypted_key: bytes) -> SimpleNamespace:
        assert algorithm == "RSA-OAEP-256"
        return SimpleNamespace(key=encrypted_key[::-1])


@pytest.fixture
def cipher() -> AzureKeyVaultSecretCipher:
    return AzureKeyVaultSecretCipher(KEY_URL, client_factory=_FakeCryptographyClient)


def test_satisfies_port(cipher: AzureKeyVaultSecretCipher) -> None:
    assert isinstance(cipher, SecretCipher)


def test_roundtrip_with_large_secret(cipher: AzureKeyVaultSecretCipher) -> None:
    secret = "ghu_" + "x" * 10_000
    ciphertext = cipher.encrypt(secret, context=CTX_ALICE)
    assert secret not in ciphertext
    assert cipher.decrypt(ciphertext, context=CTX_ALICE) == secret


def test_wrong_context_returns_none(cipher: AzureKeyVaultSecretCipher) -> None:
    ciphertext = cipher.encrypt("ghu_alice", context=CTX_ALICE)
    assert cipher.decrypt(ciphertext, context=CTX_BOB) is None


def test_named_account_is_distinct(cipher: AzureKeyVaultSecretCipher) -> None:
    named = {**CTX_ALICE, "account_id": "org1"}
    assert cipher.decrypt(cipher.encrypt("y", context=named), context=named) == "y"
    assert cipher.decrypt(cipher.encrypt("x", context=CTX_ALICE), context=named) is None


@pytest.mark.parametrize("stored", ["not-a-real-ciphertext!!", "osazkv:!!:!!:!!", "osazkv:a:b:c"])
def test_corrupt_ciphertext_returns_none(cipher: AzureKeyVaultSecretCipher, stored: str) -> None:
    assert cipher.decrypt(stored, context=CTX_ALICE) is None


def test_key_repoint_propagates(cipher: AzureKeyVaultSecretCipher) -> None:
    ciphertext = cipher.encrypt("ghu_alice", context=CTX_ALICE)
    repointed = AzureKeyVaultSecretCipher(
        "https://vault-b.vault.azure.net/keys/omnigent-cred",
        client_factory=_FakeCryptographyClient,
    )
    with pytest.raises(ValueError, match="repointed"):
        repointed.decrypt(ciphertext, context=CTX_ALICE)


def test_key_version_pin_still_reads_rotated_rows(cipher: AzureKeyVaultSecretCipher) -> None:
    ciphertext = cipher.encrypt("ghu_alice", context=CTX_ALICE)
    pinned = AzureKeyVaultSecretCipher(f"{KEY_URL}/v2", client_factory=_FakeCryptographyClient)
    assert pinned.decrypt(ciphertext, context=CTX_ALICE) == "ghu_alice"


def test_key_vault_errors_propagate(cipher: AzureKeyVaultSecretCipher) -> None:
    ciphertext = cipher.encrypt("ghu_alice", context=CTX_ALICE)

    class _Forbidden(Exception):
        status_code = 403

    def _deny(key_id: str) -> SimpleNamespace:
        def unwrap_key(algorithm: str, encrypted_key: bytes) -> SimpleNamespace:
            raise _Forbidden("no access")

        return SimpleNamespace(unwrap_key=unwrap_key)

    denied = AzureKeyVaultSecretCipher(KEY_URL, client_factory=_deny)
    with pytest.raises(_Forbidden):
        denied.decrypt(ciphertext, context=CTX_ALICE)


def test_builder_selects_azurekv(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OMNIGENT_CREDENTIAL_KMS_KEY_ID", raising=False)
    monkeypatch.delenv("OMNIGENT_CREDENTIAL_VAULT_KEY", raising=False)
    monkeypatch.setenv(CREDENTIAL_CIPHER_ENV_VAR, "azurekv")
    monkeypatch.setenv(CREDENTIAL_AZURE_KEY_ENV_VAR, KEY_URL)
    assert isinstance(build_secret_cipher(), AzureKeyVaultSecretCipher)
