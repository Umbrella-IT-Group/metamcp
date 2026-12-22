import { MetaMcpLogEntry } from "@repo/zod-types";
import { create } from "zustand";
import { subscribeWithSelector } from "zustand/middleware";

import { vanillaTrpcClient } from "../trpc";

interface LogsState {
  logs: MetaMcpLogEntry[];
  isLoading: boolean;
  isAutoRefreshing: boolean;
  totalCount: number;
  lastFetch: Date | null;

  // Actions. Read-only: `clearLogs` was removed with migration 0028's
  // audit_log — the backend procedure it called no longer exists. See
  // packages/trpc/src/routers/frontend/logs.ts.
  fetchLogs: () => Promise<void>;
  startAutoRefresh: () => void;
  stopAutoRefresh: () => void;
  setAutoRefresh: (enabled: boolean) => void;
}

let refreshInterval: NodeJS.Timeout | null = null;
const REFRESH_INTERVAL = 2000; // 2 seconds
const AUTO_REFRESH_STORAGE_KEY = "metamcp-auto-refresh-enabled";

// Every page loads this module, sign-in included, and a browser that refuses
// storage throws on the first read. The choice then lasts as long as the page.
const getStoredAutoRefreshState = (): boolean => {
  try {
    const stored = localStorage.getItem(AUTO_REFRESH_STORAGE_KEY);
    return stored ? JSON.parse(stored) : true; // Default to true (enabled)
  } catch {
    return true;
  }
};

const setStoredAutoRefreshState = (enabled: boolean): void => {
  try {
    localStorage.setItem(AUTO_REFRESH_STORAGE_KEY, JSON.stringify(enabled));
  } catch {
    // Not kept.
  }
};

export const useLogsStore = create<LogsState>()(
  subscribeWithSelector((set, get) => ({
    logs: [],
    isLoading: false,
    isAutoRefreshing: getStoredAutoRefreshState(), // Load from localStorage
    totalCount: 0,
    lastFetch: null,

    fetchLogs: async () => {
      try {
        set({ isLoading: true });

        const response = await vanillaTrpcClient.frontend.logs.get.query({
          limit: 1000,
        });

        if (response.success) {
          set({
            logs:
              response.data?.map((log) => ({
                ...log,
                timestamp: new Date(log.timestamp),
              })) || [],
            totalCount: response.totalCount || 0,
            lastFetch: new Date(),
            isLoading: false,
          });
        }
      } catch (error) {
        console.error("Failed to fetch logs:", error);
        set({ isLoading: false });

        // Check if it's an auth error the user can't recover from by staying on
        // the page. UNAUTHORIZED = not logged in. FORBIDDEN = logged in but not
        // an admin: logs.get is adminProcedure, and this store's fetch fires on
        // every page for every user (see the module init below), so without the
        // FORBIDDEN case a member browser would run a permanent 2s 403 poll loop.
        if (error && typeof error === "object" && "message" in error) {
          const errorMessage = String(error.message);
          if (
            errorMessage.includes("UNAUTHORIZED") ||
            errorMessage.includes("You must be logged in") ||
            errorMessage.includes("FORBIDDEN") ||
            errorMessage.includes("administrator role")
          ) {
            // Stop auto-refresh — retrying won't fix a missing session or role.
            const currentState = get();
            if (currentState.isAutoRefreshing) {
              currentState.stopAutoRefresh();
              console.log(
                "Auto-refresh stopped due to authentication/authorization error",
              );
            }
          }
        }
      }
    },

    startAutoRefresh: () => {
      const state = get();
      if (refreshInterval) return; // Already running

      // Fetch immediately
      state.fetchLogs();

      // Set up interval
      refreshInterval = setInterval(() => {
        const currentState = get();
        if (currentState.isAutoRefreshing) {
          currentState.fetchLogs();
        }
      }, REFRESH_INTERVAL);

      set({ isAutoRefreshing: true });
      setStoredAutoRefreshState(true); // Persist to localStorage
    },

    stopAutoRefresh: () => {
      if (refreshInterval) {
        clearInterval(refreshInterval);
        refreshInterval = null;
      }
      set({ isAutoRefreshing: false });
      setStoredAutoRefreshState(false); // Persist to localStorage
    },

    setAutoRefresh: (enabled: boolean) => {
      if (enabled) {
        get().startAutoRefresh();
      } else {
        get().stopAutoRefresh();
      }
    },
  })),
);

let started = false;

/**
 * Start fetching the logs, once per page load. The sidebar layout calls this,
 * so that importing the store fetches nothing: a build with one bundle loads it
 * on the sign-in page too, where the refused fetch would turn auto refresh off.
 */
export function startLogsPolling(): void {
  if (started) return;
  started = true;

  // Only start the interval if the user previously enabled it
  setTimeout(() => {
    const shouldAutoRefresh = getStoredAutoRefreshState();
    if (shouldAutoRefresh) {
      useLogsStore.getState().startAutoRefresh();
    }
    // Always fetch logs once when the page loads
    useLogsStore.getState().fetchLogs();
  }, 100);

  // Cleanup on page unload
  window.addEventListener("beforeunload", () => {
    if (refreshInterval) {
      clearInterval(refreshInterval);
    }
  });
}
