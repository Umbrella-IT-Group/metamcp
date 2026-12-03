import type { Notification } from "../notificationTypes";

/**
 * The Inspector page's notification panel: what it keeps and how it stays
 * bounded.
 *
 * An upstream server chooses how often it notifies and how much each message
 * carries (progress ticks, stderr lines, log messages), and the page held every
 * one in React state until the tab was closed or the target changed. A chatty
 * or hostile server could therefore grow the tab's memory without limit, and
 * each render re-serialized all of it. The history is capped three ways: a
 * count of entries, a total of held bytes, and a ceiling on one entry (an
 * oversized one is kept as a short preview, not dropped, so the panel still
 * shows that it arrived). Whatever the first two evict is counted, and the
 * panel says how many were dropped, so a missing row is explained.
 */

/** Entries kept, newest first. */
export const MAX_NOTIFICATION_ENTRIES = 200;
/** Bytes kept in total (UTF-8 size of each entry's serialized notification). */
export const MAX_NOTIFICATION_HISTORY_BYTES = 512 * 1024;
/** Bytes one entry may hold before it is cut to a preview. */
export const MAX_NOTIFICATION_ENTRY_BYTES = 8 * 1024;
/** Characters of an oversized entry's body kept in its preview. */
export const NOTIFICATION_PREVIEW_CHARS = 1_000;

const UTF8 = new TextEncoder();

export interface NotificationEntry {
  id: string;
  notification: Notification;
  timestamp: Date;
  type: "notification" | "stderr";
  /** True when the body was cut to fit MAX_NOTIFICATION_ENTRY_BYTES. */
  truncated?: boolean;
  /** UTF-8 size of the entry as held (after any cut). */
  bytes: number;
}

export interface NotificationHistory {
  /** Newest first. */
  entries: NotificationEntry[];
  /** Entries evicted by the count or byte cap since the history was emptied. */
  dropped: number;
  /** Sum of `bytes` over `entries`. */
  heldBytes: number;
}

export const EMPTY_NOTIFICATION_HISTORY: NotificationHistory = {
  entries: [],
  dropped: 0,
  heldBytes: 0,
};

function byteLength(value: unknown): number {
  let text: string | undefined;
  try {
    text = JSON.stringify(value);
  } catch {
    // A value that cannot be serialized (a cycle, a BigInt) cannot be shown by
    // the panel either; count it as oversized so it is cut to a preview.
    return Number.POSITIVE_INFINITY;
  }
  return UTF8.encode(text ?? "").byteLength;
}

function preview(value: unknown): string {
  let text: string;
  try {
    text = JSON.stringify(value) ?? "";
  } catch {
    text = "[unserializable]";
  }
  return text.length > NOTIFICATION_PREVIEW_CHARS
    ? `${text.slice(0, NOTIFICATION_PREVIEW_CHARS)}...`
    : text;
}

/**
 * The notification with its body cut to a preview. `method` is kept (the panel
 * sorts and filters on it) after a length cut of its own; a stderr entry keeps
 * its `content` text, which is what the panel renders for it.
 */
function cutNotification(
  notification: Notification,
  type: NotificationEntry["type"],
): Notification {
  const record = notification as { method?: unknown; params?: unknown };
  const method =
    typeof record.method === "string"
      ? record.method.slice(0, 200)
      : "notifications/truncated";
  const params = record.params as { content?: unknown } | undefined;
  if (type === "stderr" && typeof params?.content === "string") {
    return {
      method,
      params: {
        content:
          params.content.length > NOTIFICATION_PREVIEW_CHARS
            ? `${params.content.slice(0, NOTIFICATION_PREVIEW_CHARS)}... (cut)`
            : params.content,
      },
    } as Notification;
  }
  return {
    method,
    params: { truncated: true, preview: preview(record.params) },
  } as Notification;
}

/**
 * The history with `entry` added as the newest row, within the caps. Pure: the
 * input history is not modified.
 */
export function appendNotification(
  history: NotificationHistory,
  entry: Omit<NotificationEntry, "bytes" | "truncated">,
): NotificationHistory {
  let notification = entry.notification;
  let bytes = byteLength(notification);
  let truncated = false;
  if (bytes > MAX_NOTIFICATION_ENTRY_BYTES) {
    notification = cutNotification(notification, entry.type);
    bytes = byteLength(notification);
    truncated = true;
  }

  const held: NotificationEntry = { ...entry, notification, bytes };
  if (truncated) held.truncated = true;

  const entries = [held, ...history.entries];
  let heldBytes = history.heldBytes + bytes;
  let dropped = history.dropped;
  while (
    entries.length > 1 &&
    (entries.length > MAX_NOTIFICATION_ENTRIES ||
      heldBytes > MAX_NOTIFICATION_HISTORY_BYTES)
  ) {
    const oldest = entries.pop();
    if (!oldest) break;
    heldBytes -= oldest.bytes;
    dropped += 1;
  }
  return { entries, dropped, heldBytes };
}

/**
 * The history without one entry, which the user removed on purpose. It is not
 * counted as dropped. Emptying the history clears the count with it, since
 * nothing is left for the count to explain.
 */
export function removeNotification(
  history: NotificationHistory,
  id: string,
): NotificationHistory {
  const entries = history.entries.filter((entry) => entry.id !== id);
  if (entries.length === history.entries.length) return history;
  if (entries.length === 0) return EMPTY_NOTIFICATION_HISTORY;
  return {
    entries,
    dropped: history.dropped,
    heldBytes: entries.reduce((sum, entry) => sum + entry.bytes, 0),
  };
}
