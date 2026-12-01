// Unit tests for frontend UI states
// Validates: Requirements 3.4, 3.6, 3.7, 3.8

import { describe, it, expect } from "vitest";
import { deriveReaderStatus, getNoBookMsg, isErrorPayload } from "./helpers";
import type { QRPayload } from "./types";

describe("UI State: deriveReaderStatus", () => {
  it("loading state returns disconnected", () => {
    expect(deriveReaderStatus("loading", null)).toBe("disconnected");
  });

  it("error state with no payload returns disconnected", () => {
    expect(deriveReaderStatus("error", null)).toBe("disconnected");
  });

  it("connected state with items returns connected", () => {
    const payload = { items: ["12345"] } as any;
    expect(deriveReaderStatus("connected", payload)).toBe("connected");
  });

  it("connected state with empty items returns scanning", () => {
    const payload = { items: [] } as any;
    expect(deriveReaderStatus("connected", payload)).toBe("scanning");
  });
});

describe("UI State: getNoBookMsg", () => {
  it("returns 'No books detected' when item count is 0", () => {
    expect(getNoBookMsg(0)).toBe("No books detected");
  });

  it("returns empty string when item count is non-zero", () => {
    expect(getNoBookMsg(1)).toBe("");
    expect(getNoBookMsg(5)).toBe("");
  });
});

describe("UI State: isErrorPayload", () => {
  it("returns true when object has an 'error' key", () => {
    expect(isErrorPayload({ error: "x", detail: "y" })).toBe(true);
  });

  it("returns false for a valid QR payload (has 'version' key, no 'error')", () => {
    const qr: Partial<QRPayload> = {
      version: 1,
      reader_id: "kiosk-1",
      items: [],
      issued_at: 1700000000,
      nonce: "abc",
      signature: "sig",
    };
    expect(isErrorPayload(qr as object)).toBe(false);
  });

  it("returns false for an empty object", () => {
    expect(isErrorPayload({})).toBe(false);
  });
});
