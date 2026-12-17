/**
 * Client for the git host token endpoints (``/v1/connections/git-tokens``).
 *
 * Lets a signed-in user save a personal access token per git host so their
 * sandboxes can clone and push private repositories there. The server stores
 * the token encrypted and never returns it: every response carries only the
 * host, a label and timestamps.
 */

import { authenticatedFetch } from "./identity";

/** A saved token as the server lists it; never includes the secret. */
export interface GitTokenEntry {
  /** Bare lowercase hostname, e.g. ``"github.com"``. */
  host: string;
  /** Free-text label the user gave the token, or null. */
  label: string | null;
  /** Username git presents with the token, or null for the server default. */
  username: string | null;
  /** Unix epoch seconds the token was last saved. */
  updated_at: number;
}

/** Fields the user supplies when saving a token for a host. */
export interface SaveGitTokenInput {
  token: string;
  label?: string;
  username?: string;
}

const ENDPOINT = "/v1/connections/git-tokens";

/** The server's ``detail`` message from a failed response, else ``fallback``. */
async function errorDetail(res: Response, fallback: string): Promise<string> {
  try {
    const body = (await res.json()) as { detail?: unknown };
    if (typeof body.detail === "string" && body.detail.trim() !== "") return body.detail;
  } catch {
    // Not JSON: use the fallback.
  }
  return fallback;
}

/** List the current user's saved git tokens. */
export async function listGitTokens(): Promise<GitTokenEntry[]> {
  const res = await authenticatedFetch(ENDPOINT);
  if (!res.ok) {
    throw new Error(await errorDetail(res, `Git tokens failed: ${res.status}`));
  }
  const body = (await res.json()) as { tokens?: GitTokenEntry[] };
  return body.tokens ?? [];
}

/** Save (or replace) the token for ``host``. Rejects with the server's ``detail`` on bad input. */
export async function saveGitToken(host: string, input: SaveGitTokenInput): Promise<GitTokenEntry> {
  const res = await authenticatedFetch(`${ENDPOINT}/${encodeURIComponent(host)}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  if (!res.ok) {
    throw new Error(await errorDetail(res, `Couldn't save the token: ${res.status}`));
  }
  return (await res.json()) as GitTokenEntry;
}

/** Remove the saved token for ``host``; resolves whether one was deleted. */
export async function deleteGitToken(host: string): Promise<boolean> {
  const res = await authenticatedFetch(`${ENDPOINT}/${encodeURIComponent(host)}`, {
    method: "DELETE",
  });
  if (!res.ok) {
    throw new Error(await errorDetail(res, `Couldn't remove the token: ${res.status}`));
  }
  return ((await res.json()) as { deleted?: boolean }).deleted === true;
}
