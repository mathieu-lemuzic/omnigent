/**
 * Settings panel for git host tokens: lists the user's saved personal access tokens and saves or
 * removes one per host, so their sandboxes can clone and push private repositories. The server
 * keeps tokens encrypted and never sends them back, so this panel never holds one past a save.
 */

import { useCallback, useEffect, useState, type FormEvent } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { deleteGitToken, listGitTokens, saveGitToken, type GitTokenEntry } from "@/lib/gitTokens";
import { GIT_TOKEN_HOST, GIT_TOKENS_ENTRY } from "@/pages/settings/search/catalog/integrations";
import { settingsControlProps } from "@/pages/settings/search/settingsControl";
import { SettingsEntryLabel, SettingsItem } from "@/pages/settings/search/SettingsItem";

function errorMessage(error: unknown, fallback: string): string {
  return error instanceof Error && error.message ? error.message : fallback;
}

export function GitTokensIntegrationControl() {
  const [tokens, setTokens] = useState<GitTokenEntry[] | null | "loading">("loading");
  const [label, setLabel] = useState("");
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      setTokens(await listGitTokens());
    } catch {
      setTokens(null);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const onSave = useCallback(
    async (event: FormEvent) => {
      event.preventDefault();
      setError(null);
      setBusy(true);
      try {
        const trimmedLabel = label.trim();
        await saveGitToken(GIT_TOKEN_HOST, {
          token,
          ...(trimmedLabel ? { label: trimmedLabel } : {}),
        });
        setToken("");
        setLabel("");
        await refresh();
      } catch (failure) {
        setError(errorMessage(failure, "Couldn't save the token."));
      } finally {
        setBusy(false);
      }
    },
    [label, token, refresh],
  );

  const onRemove = useCallback(
    async (host: string) => {
      setError(null);
      setBusy(true);
      try {
        await deleteGitToken(host);
        await refresh();
      } catch (failure) {
        setError(errorMessage(failure, "Couldn't remove the token."));
      } finally {
        setBusy(false);
      }
    },
    [refresh],
  );

  return (
    <SettingsItem entry={GIT_TOKENS_ENTRY} className="flex flex-col gap-4">
      <SettingsEntryLabel entry={GIT_TOKENS_ENTRY} labelClassName="text-sm" />
      <p className="-mt-2 text-xs text-muted-foreground">
        Tokens are stored encrypted on the server and handed to your sandboxes only for git
        operations on github.com. A connected GitHub account takes precedence; without either,
        sandboxes use the shared token, if the server has one.
      </p>

      {tokens === "loading" && <p className="text-sm text-muted-foreground">Checking…</p>}
      {tokens === null && (
        <p className="text-sm text-muted-foreground">Saved git tokens are unavailable.</p>
      )}
      {Array.isArray(tokens) && tokens.length === 0 && (
        <p className="text-sm text-muted-foreground">No git tokens saved.</p>
      )}
      {Array.isArray(tokens) && tokens.length > 0 && (
        <ul className="flex flex-col gap-2" data-testid="git-tokens-list">
          {tokens.map((entry) => (
            <li
              key={entry.host}
              className="flex items-center justify-between gap-3 rounded-md border border-border px-3 py-2"
            >
              <span className="min-w-0 truncate text-sm">
                <span className="font-medium">{entry.host}</span>
                {entry.label && <span className="text-muted-foreground"> · {entry.label}</span>}
              </span>
              <Button
                variant="ghost"
                size="sm"
                className="h-8 shrink-0"
                {...settingsControlProps(GIT_TOKENS_ENTRY, "remove", { runtime: entry.host })}
                disabled={busy}
                onClick={() => void onRemove(entry.host)}
              >
                Remove
              </Button>
            </li>
          ))}
        </ul>
      )}

      <form className="flex flex-wrap items-center gap-2" onSubmit={(e) => void onSave(e)}>
        <Input
          {...settingsControlProps(GIT_TOKENS_ENTRY, "label")}
          type="text"
          placeholder="Label (optional)"
          className="h-9 w-44"
          value={label}
          onChange={(e) => setLabel(e.target.value)}
          data-testid="git-tokens-label"
        />
        <Input
          {...settingsControlProps(GIT_TOKENS_ENTRY, "token")}
          type="password"
          autoComplete="off"
          placeholder="Personal access token"
          className="h-9 w-56"
          value={token}
          onChange={(e) => setToken(e.target.value)}
          data-testid="git-tokens-token"
        />
        <Button
          type="submit"
          size="sm"
          className="h-9"
          {...settingsControlProps(GIT_TOKENS_ENTRY, "save")}
          disabled={busy || token === ""}
          data-testid="git-tokens-save"
        >
          Save
        </Button>
      </form>

      {error && (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      )}
    </SettingsItem>
  );
}
