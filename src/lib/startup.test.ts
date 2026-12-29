import { describe, expect, it } from "vitest";

import {
  initialStartupState,
  startupIssueMessage,
  startupReducer,
} from "./startup";

describe("startupReducer", () => {
  it("finishes a successful startup", () => {
    expect(startupReducer(initialStartupState, { type: "finished" })).toEqual({
      status: "ready",
    });
  });

  it("keeps the latest startup failure after initialization finishes", () => {
    const degraded = startupReducer(initialStartupState, {
      type: "failed",
      error: "Failed to load OTP codes.",
    });

    expect(startupReducer(degraded, { type: "finished" })).toEqual({
      status: "degraded",
      error: "Failed to load OTP codes.",
    });
  });

  it("resets a degraded startup before retrying", () => {
    const degraded = startupReducer(initialStartupState, {
      type: "failed",
      error: "Unable to verify authentication.",
    });

    expect(startupReducer(degraded, { type: "reset" })).toEqual(
      initialStartupState,
    );
  });
});

describe("local startup diagnostics", () => {
  it("shows an actionable failure and never displays arbitrary error payloads", () => {
    expect(startupIssueMessage("store_in_use")).toContain("Quit both copies");
    expect(startupIssueMessage("recovery_required")).toContain("Preserve");
    expect(startupIssueMessage("key_unavailable")).toContain("Keychain");
    expect(startupIssueMessage("durability_pending")).toContain("saved change");
    expect(startupIssueMessage("storage_unavailable")).toContain("permissions");
    expect(startupIssueMessage({ detail: "private fixture" })).toEqual(
      startupIssueMessage("unknown"),
    );
    expect(startupIssueMessage("private fixture")).not.toContain(
      "private fixture",
    );
  });
});
