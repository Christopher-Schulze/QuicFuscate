import { afterEach, describe, expect, test, vi } from "vitest";
import { fireEvent, render, screen } from "../../testing-library";

import DesktopErrorPage from "../../../../../../../apps/svelte-desktop/src/routes/+error.svelte";

describe("desktop error page", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  test("renders error message with status and retry action", () => {
    render(DesktopErrorPage, {
      error: new Error("connection refused"),
      status: 503,
    });

    expect(screen.getByText("Something went wrong")).toBeInTheDocument();
    expect(screen.getByText(/HTTP 503/)).toBeInTheDocument();
    expect(screen.getByText(/connection refused/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Try Again" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Restart App" })).toBeInTheDocument();
  });

  test("renders string error without status prefix confusion", () => {
    render(DesktopErrorPage, {
      error: "disk full",
      status: 500,
    });

    expect(screen.getByText(/HTTP 500/)).toBeInTheDocument();
    expect(screen.getByText(/disk full/)).toBeInTheDocument();
  });

  test("Try Again clears the route hash and then reloads exactly once", async () => {
    // The route owns this wiring itself; the shared FatalErrorScreen test only
    // covers its callback. The browser location is the observable boundary.
    const hashAtReload: string[] = [];
    const location = {
      hash: "#/tunnels/broken",
      reload: vi.fn(() => {
        hashAtReload.push(location.hash);
      }),
    };
    vi.stubGlobal("location", location);

    render(DesktopErrorPage, {
      error: new Error("connection refused"),
      status: 503,
    });

    // Rendering must not trigger the retry action.
    expect(location.reload).not.toHaveBeenCalled();
    expect(location.hash).toBe("#/tunnels/broken");

    await fireEvent.click(screen.getByRole("button", { name: "Try Again" }));

    expect(location.reload).toHaveBeenCalledTimes(1);
    expect(hashAtReload).toEqual([""]);
    expect(screen.getByText(/HTTP 503/)).toBeInTheDocument();
    expect(screen.getByText(/connection refused/)).toBeInTheDocument();
  });
});
