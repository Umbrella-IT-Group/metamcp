/**
 * The Inspector's notification panel keeps what an upstream server sends, and
 * a server decides how much and how often. These pin the three caps (count,
 * total bytes, one entry), that an oversized entry is cut to a preview rather
 * than lost, that the panel says how many entries were dropped, and that
 * removing an entry by hand is not counted as a drop.
 */
import * as React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { NotificationsPanel } from "@/app/[locale]/(sidebar)/mcp-inspector/components/notifications-panel";
import type { Notification } from "@/lib/notificationTypes";

import {
  appendNotification,
  EMPTY_NOTIFICATION_HISTORY,
  MAX_NOTIFICATION_ENTRIES,
  MAX_NOTIFICATION_ENTRY_BYTES,
  MAX_NOTIFICATION_HISTORY_BYTES,
  type NotificationHistory,
  removeNotification,
} from "./notification-history";

type NotificationInput = Parameters<typeof appendNotification>[1];

let n = 0;
const progress = (size = 0): NotificationInput => {
  n += 1;
  return {
    id: `n-${n}`,
    notification: {
      method: "notifications/progress",
      params: { progressToken: "t", progress: n, pad: "x".repeat(size) },
    } as Notification,
    timestamp: new Date(0),
    type: "notification",
  };
};

const fill = (count: number, size = 0): NotificationHistory => {
  let history = EMPTY_NOTIFICATION_HISTORY;
  for (let i = 0; i < count; i++) {
    history = appendNotification(history, progress(size));
  }
  return history;
};

describe("appendNotification", () => {
  it("adds the newest entry first and leaves its input alone", () => {
    const first = appendNotification(EMPTY_NOTIFICATION_HISTORY, progress());
    const second = appendNotification(first, progress());

    expect(first.entries).toHaveLength(1);
    expect(second.entries.map((e) => e.id)).toEqual([`n-${n}`, `n-${n - 1}`]);
    expect(second.dropped).toBe(0);
    expect(EMPTY_NOTIFICATION_HISTORY.entries).toHaveLength(0);
  });

  it("holds at most MAX_NOTIFICATION_ENTRIES, evicting the oldest and counting them", () => {
    const history = fill(MAX_NOTIFICATION_ENTRIES + 25);

    expect(history.entries).toHaveLength(MAX_NOTIFICATION_ENTRIES);
    expect(history.dropped).toBe(25);
    // The newest survived, the oldest went.
    expect(history.entries[0]?.id).toBe(`n-${n}`);
    expect(history.entries.some((e) => e.id === `n-${n - 224}`)).toBe(false);
  });

  it("holds at most MAX_NOTIFICATION_HISTORY_BYTES in total", () => {
    // Entries just under the per-entry ceiling: the byte cap bites well before
    // the count cap does.
    const history = fill(
      Math.ceil(MAX_NOTIFICATION_HISTORY_BYTES / 6_000) * 3,
      6_000,
    );

    expect(history.heldBytes).toBeLessThanOrEqual(
      MAX_NOTIFICATION_HISTORY_BYTES,
    );
    expect(history.entries.length).toBeLessThan(MAX_NOTIFICATION_ENTRIES);
    expect(history.dropped).toBeGreaterThan(0);
    expect(history.entries.length + history.dropped).toBe(
      Math.ceil(MAX_NOTIFICATION_HISTORY_BYTES / 6_000) * 3,
    );
    expect(history.heldBytes).toBe(
      history.entries.reduce((sum, e) => sum + e.bytes, 0),
    );
  });

  it("cuts an oversized entry to a preview instead of holding or dropping it", () => {
    const huge = "Z".repeat(5 * 1024 * 1024);
    const history = appendNotification(EMPTY_NOTIFICATION_HISTORY, {
      ...progress(),
      notification: {
        method: "notifications/message",
        params: { data: huge },
      } as Notification,
    });

    const [held] = history.entries;
    expect(history.entries).toHaveLength(1);
    expect(held?.truncated).toBe(true);
    expect(held?.bytes).toBeLessThan(MAX_NOTIFICATION_ENTRY_BYTES);
    expect(history.heldBytes).toBe(held?.bytes);
    expect(held?.notification.method).toBe("notifications/message");
    const params = (held?.notification as { params: Record<string, unknown> })
      .params;
    expect(params.truncated).toBe(true);
    expect(String(params.preview).length).toBeLessThan(2_000);
    expect(JSON.stringify(held)).not.toContain("Z".repeat(2_000));
    expect(history.dropped).toBe(0);
  });

  it("measures bytes, not characters, so multi-byte text counts in full", () => {
    // 3,000 characters of 3-byte text is 9,000 bytes: over the entry ceiling
    // although under it as a character count.
    const history = appendNotification(EMPTY_NOTIFICATION_HISTORY, {
      ...progress(),
      notification: {
        method: "notifications/message",
        params: { data: "€".repeat(3_000) },
      } as Notification,
    });
    expect(history.entries[0]?.truncated).toBe(true);
  });

  it("keeps the readable text of an oversized stderr line, cut", () => {
    const history = appendNotification(EMPTY_NOTIFICATION_HISTORY, {
      ...progress(),
      type: "stderr",
      notification: {
        method: "notifications/stderr",
        params: { content: "E".repeat(50_000) },
      } as Notification,
    });
    const held = history.entries[0];
    const content = (held?.notification as { params: { content: string } })
      .params.content;
    expect(held?.truncated).toBe(true);
    expect(content.startsWith("E".repeat(100))).toBe(true);
    expect(content.length).toBeLessThan(1_100);
  });

  it("does not throw on a notification that cannot be serialized", () => {
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    const history = appendNotification(EMPTY_NOTIFICATION_HISTORY, {
      ...progress(),
      notification: {
        method: "notifications/message",
        params: cyclic,
      } as Notification,
    });
    expect(history.entries[0]?.truncated).toBe(true);
    expect(history.entries[0]?.bytes).toBeLessThan(
      MAX_NOTIFICATION_ENTRY_BYTES,
    );
  });
});

describe("removeNotification", () => {
  it("removes one entry without counting it as dropped, and re-sums the bytes", () => {
    const history = fill(3, 100);
    const [newest, middle, oldest] = history.entries;
    const next = removeNotification(history, middle?.id ?? "");

    expect(next.entries.map((e) => e.id)).toEqual([newest?.id, oldest?.id]);
    expect(next.dropped).toBe(0);
    expect(next.heldBytes).toBe((newest?.bytes ?? 0) + (oldest?.bytes ?? 0));
  });

  it("keeps the dropped count while entries remain and clears it when none do", () => {
    let history = fill(MAX_NOTIFICATION_ENTRIES + 2);
    history = removeNotification(history, history.entries[0]?.id ?? "");
    expect(history.dropped).toBe(2);

    const single = removeNotification(
      appendNotification(EMPTY_NOTIFICATION_HISTORY, progress()),
      `n-${n}`,
    );
    expect(single).toBe(EMPTY_NOTIFICATION_HISTORY);
  });

  it("returns the same history for an unknown id", () => {
    const history = fill(2);
    expect(removeNotification(history, "nope")).toBe(history);
  });
});

describe("NotificationsPanel", () => {
  beforeEach(() => {
    // Vitest emits the classic JSX runtime here; Next supplies its own.
    vi.stubGlobal("React", React);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  const render = (history: NotificationHistory) =>
    renderToStaticMarkup(
      <NotificationsPanel
        notifications={history.entries}
        droppedCount={history.dropped}
        onClearNotifications={() => undefined}
        onRemoveNotification={() => undefined}
      />,
    );

  it("says how many older notifications were dropped", () => {
    const html = render(fill(MAX_NOTIFICATION_ENTRIES + 7));
    expect(html).toContain("7 older notifications were dropped");
    expect(html).toContain(`newest ${MAX_NOTIFICATION_ENTRIES}`);
  });

  it("uses the singular for one", () => {
    const html = render(fill(MAX_NOTIFICATION_ENTRIES + 1));
    expect(html).toContain("1 older notification was dropped");
  });

  it("shows no drop line when nothing was dropped", () => {
    expect(render(fill(3))).not.toContain("dropped");
  });

  it("marks an entry that was cut", () => {
    const history = appendNotification(EMPTY_NOTIFICATION_HISTORY, {
      ...progress(),
      notification: {
        method: "notifications/message",
        params: { data: "Q".repeat(100_000) },
      } as Notification,
    });
    expect(render(history)).toContain("showing a preview");
  });
});
