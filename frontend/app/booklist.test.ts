// Feature: secure-rfid-library-kiosk, Property 8: Book List Display Cap
// Validates: Requirements 3.5

import { describe, expect } from "vitest";
import { test, fc } from "@fast-check/vitest";
import { getDisplayedItems } from "./helpers";

describe("Property 8: Book List Display Cap", () => {
  test.prop([
    fc.array(fc.stringMatching(/^[0-9]{5}$/)),
  ])(
    "shown.length <= 20; overflow is correct for all list lengths",
    (items) => {
      const { shown, overflow } = getDisplayedItems(items);

      // Always at most 20 items shown
      expect(shown.length).toBeLessThanOrEqual(20);

      if (items.length > 20) {
        // Overflow items count reported correctly
        expect(overflow).toBe(items.length - 20);
        expect(shown.length).toBe(20);
      } else {
        // No overflow when list fits
        expect(overflow).toBe(0);
        expect(shown.length).toBe(items.length);
      }
    }
  );
});
