export type StartupState =
  | { status: "loading" }
  | { status: "ready" }
  | { status: "degraded"; error: string };

export type StartupAction =
  { type: "finished" } | { type: "failed"; error: string } | { type: "reset" };

export const initialStartupState: StartupState = { status: "loading" };

export function startupReducer(
  state: StartupState,
  action: StartupAction,
): StartupState {
  switch (action.type) {
    case "finished":
      return state.status === "degraded" ? state : { status: "ready" };
    case "failed":
      return { status: "degraded", error: action.error };
    case "reset":
      return initialStartupState;
  }
}

/** Only render known local diagnostics. Native errors may contain private paths. */
export function startupIssueMessage(issue: unknown): string {
  switch (issue) {
    case "store_in_use":
      return "Another OTPBar instance is using local history. Quit both copies and open one.";
    case "key_unavailable":
      return "Local history is locked. Check Keychain access, then quit and reopen OTPBar.";
    case "storage_unavailable":
      return "Local storage is unavailable. Check disk space and permissions, then quit and reopen OTPBar.";
    case "durability_pending":
      return "OTPBar could not confirm a saved change. Check disk space, then quit and reopen OTPBar.";
    case "recovery_required":
      return "Local history needs recovery. Monitoring is stopped. Preserve your local data and Keychain entry before troubleshooting.";
    default:
      return "Failed to load recent codes. Quit and reopen OTPBar.";
  }
}
