import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type * as IdentityApi from "@/lib/identity";

const mocks = vi.hoisted(() => ({ authenticatedFetch: vi.fn() }));

vi.mock("@/lib/identity", async (importOriginal) => ({
  ...(await importOriginal<typeof IdentityApi>()),
  authenticatedFetch: (...args: unknown[]) => mocks.authenticatedFetch(...args),
}));
import { GitTokensIntegrationControl } from "./GitTokensIntegrationControl";

const SAVED = {
  host: "github.com",
  label: "work laptop",
  username: null,
  updated_at: 1_730_000_000,
};

function reply(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status });
}

/** The requests that changed something, as `METHOD url` with the parsed body. */
function writes() {
  return mocks.authenticatedFetch.mock.calls
    .filter(([, init]) => init?.method)
    .map(([url, init]) => ({
      call: `${init.method} ${url}`,
      body: init.body ? JSON.parse(init.body) : undefined,
    }));
}

function renderPanel(tokens: unknown[] = [SAVED]) {
  mocks.authenticatedFetch.mockImplementation(async (_url: string, init?: { method?: string }) => {
    if (init?.method === "PUT") return reply(SAVED);
    if (init?.method === "DELETE") return reply({ deleted: true });
    return reply({ tokens });
  });
  return render(
    <MemoryRouter>
      <GitTokensIntegrationControl />
    </MemoryRouter>,
  );
}

describe("GitTokensIntegrationControl", () => {
  beforeEach(() => {
    mocks.authenticatedFetch.mockReset();
  });

  it("lists saved hosts and labels without any token", async () => {
    renderPanel();
    expect(await screen.findByText("github.com")).toBeInTheDocument();
    expect(screen.getByText(/work laptop/)).toBeInTheDocument();
    expect(screen.getByLabelText("Personal access token")).toHaveValue("");
  });

  it("saves the token for github.com and clears the field", async () => {
    renderPanel([]);
    await screen.findByText("No git tokens saved.");
    await userEvent.type(screen.getByLabelText("Token label"), " work ");
    await userEvent.type(screen.getByLabelText("Personal access token"), "ghp_secret");
    await userEvent.click(screen.getByRole("button", { name: "Save token" }));

    await waitFor(() => expect(screen.getByLabelText("Personal access token")).toHaveValue(""));
    expect(writes()).toEqual([
      {
        call: "PUT /v1/connections/git-tokens/github.com",
        body: { token: "ghp_secret", label: "work" },
      },
    ]);
    expect(document.body.textContent).not.toContain("ghp_secret");
  });

  it("shows the server's error detail when saving fails", async () => {
    renderPanel([]);
    await screen.findByText("No git tokens saved.");
    mocks.authenticatedFetch.mockImplementationOnce(async () =>
      reply({ detail: "Token is not valid for this host." }, 422),
    );
    await userEvent.type(screen.getByLabelText("Personal access token"), "bad");
    await userEvent.click(screen.getByRole("button", { name: "Save token" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Token is not valid for this host.");
  });

  it("removes a saved token", async () => {
    renderPanel();
    await userEvent.click(
      await screen.findByRole("button", { name: "Remove token for github.com" }),
    );
    await waitFor(() =>
      expect(writes()).toEqual([
        { call: "DELETE /v1/connections/git-tokens/github.com", body: undefined },
      ]),
    );
  });
});
