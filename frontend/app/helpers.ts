// helpers.ts — pure logic helpers extracted from page.tsx for testability
import type { KioskState, ReaderStatus } from "./types";

/**
 * Derive the RFID reader status from the fetch status and current payload.
 * - "loading" or "error" with no payload → "disconnected"
 * - "connected" with ≥1 items → "connected"
 * - "connected" with 0 items → "scanning"
 */
export function deriveReaderStatus(
  status: string,
  payload: { items: string[] } | null
): ReaderStatus {
  if (status === "loading") return "disconnected";
  if (status === "error") return "disconnected";
  // status === "connected"
  if (payload && payload.items.length > 0) return "connected";
  return "scanning";
}

/**
 * Slice up to 20 items for display and report the overflow count.
 * Shows at most 20 items; when L > 20 shows first 20 and overflow indicator.
 */
export function getDisplayedItems(items: string[]): { shown: string[]; overflow: number } {
  return {
    shown: items.slice(0, 20),
    overflow: Math.max(0, items.length - 20),
  };
}

/**
 * Returns the "no books" display message for a given item count.
 */
export function getNoBookMsg(count: number): string {
  if (count === 0) return "No books detected";
  return "";
}

/**
 * Returns true if the given object is an ErrorPayload (has an "error" key).
 */
export function isErrorPayload(data: object): boolean {
  return "error" in data;
}
