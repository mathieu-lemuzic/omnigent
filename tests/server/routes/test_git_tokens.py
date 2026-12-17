"""Tests for personal git tokens: store, routes and the host-credential broker fallback."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from omnigent.connections.git_tokens import GitTokenStore, normalize_git_host
from omnigent.connections.github import GithubConnectionStore
from omnigent.host.identity import MANAGED_HOST_TOKEN_HEADER
from omnigent.server.github_app import GitHubTokenSet
from omnigent.server.routes.connections_git_tokens import create_git_tokens_router
from omnigent.server.routes.host_credentials import create_host_credentials_router

_OWNER = "alice@example.com"
_HEADERS = {MANAGED_HOST_TOKEN_HEADER: "launch"}


class _Cipher:  # test double for SecretCipher, bound to the row context
    def encrypt(self, plaintext: str, *, context) -> str:
        return base64.b64encode(json.dumps([dict(context), plaintext]).encode()).decode()

    def decrypt(self, ciphertext: str, *, context):
        ctx, plaintext = json.loads(base64.b64decode(ciphertext))
        return plaintext if ctx == dict(context) else None


@dataclass
class _Managed:
    user_id: str


class _HostStore:
    def resolve_launch_token(self, host_id: str, token: str) -> _Managed | None:
        return _Managed(_OWNER) if (host_id, token) == ("h1", "launch") else None


@pytest.fixture
def store(db_uri: str) -> GitTokenStore:
    return GitTokenStore(db_uri, _Cipher())


def _app(store: GitTokenStore, *, github_store=None) -> TestClient:
    app = FastAPI()
    app.state.github_store = github_store
    app.state.github_client = None
    app.include_router(create_git_tokens_router(store), prefix="/v1")
    app.include_router(create_host_credentials_router(_HostStore(), store), prefix="/v1")  # type: ignore[arg-type]
    return TestClient(app)


def test_host_normalization_only_allows_github() -> None:
    assert normalize_git_host("  GitHub.COM ") == "github.com"
    for bad in ("https://github.com", "github.com/org", "github.com:443", "", "gitlab.com"):
        with pytest.raises(ValueError):
            normalize_git_host(bad)


def test_save_list_delete_never_returns_token(store: GitTokenStore) -> None:
    client = _app(store)
    saved = client.put(
        "/v1/connections/git-tokens/GitHub.com", json={"token": "ghp_secret", "label": "work"}
    )
    assert saved.status_code == 200
    assert saved.json()["host"] == "github.com"
    listed = client.get("/v1/connections/git-tokens")
    assert [t["host"] for t in listed.json()["tokens"]] == ["github.com"]
    assert "ghp_secret" not in saved.text + listed.text
    assert client.delete("/v1/connections/git-tokens/github.com").json() == {"deleted": True}
    assert client.get("/v1/connections/git-tokens").json() == {"tokens": []}


@pytest.mark.parametrize(
    ("host", "body"),
    [
        ("github.com", {"token": ""}),
        ("github.com", {"token": "two words"}),
        ("gitlab.com", {"token": "tok"}),
    ],
)
def test_save_rejects_bad_input(store: GitTokenStore, host: str, body: dict) -> None:
    assert _app(store).put(f"/v1/connections/git-tokens/{host}", json=body).status_code == 400


def test_broker_serves_saved_token_without_github_app(store: GitTokenStore) -> None:
    store.put(_OWNER, "github.com", token="ghp_pat")
    resp = _app(store).get("/v1/hosts/h1/credentials/github", headers=_HEADERS)
    assert resp.json() == {
        "connected": True,
        "owner": _OWNER,
        "username": "x-access-token",
        "token": "ghp_pat",
    }
    assert resp.headers["cache-control"] == "no-store"


def test_broker_reports_not_connected_without_token(store: GitTokenStore) -> None:
    resp = _app(store).get("/v1/hosts/h1/credentials/github", headers=_HEADERS)
    assert resp.json() == {"connected": False}


def test_broker_requires_valid_launch_token(store: GitTokenStore) -> None:
    store.put(_OWNER, "github.com", token="ghp_pat")
    client = _app(store)
    bad = {MANAGED_HOST_TOKEN_HEADER: "nope"}
    assert client.get("/v1/hosts/h1/credentials/github", headers=bad).status_code == 401


def test_github_app_token_wins_over_saved_token(db_uri: str, store: GitTokenStore) -> None:
    app_store = GithubConnectionStore(db_uri, _Cipher())
    app_store.upsert(
        _OWNER,
        github_login="octocat",
        github_user_id=42,
        tokens=GitHubTokenSet("ghu_app", "ghr_x", None, None, "repo"),
    )
    store.put(_OWNER, "github.com", token="ghp_pat")
    resp = _app(store, github_store=app_store).get(
        "/v1/hosts/h1/credentials/github", headers=_HEADERS
    )
    assert resp.json()["token"] == "ghu_app"


def test_saved_token_used_when_app_not_linked(db_uri: str, store: GitTokenStore) -> None:
    app_store = GithubConnectionStore(db_uri, _Cipher())
    store.put(_OWNER, "github.com", token="ghp_pat")
    resp = _app(store, github_store=app_store).get(
        "/v1/hosts/h1/credentials/github", headers=_HEADERS
    )
    assert resp.json()["token"] == "ghp_pat"
