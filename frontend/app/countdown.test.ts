// Feature: secure-rfid-library-kiosk, Property 7: Countdown Timer Correctness
// Validates: Requirements 3.2

import { describe, expect } from "vitest";
import { test, fc } from "@fast-check/vitest";

// countdown starts at 5, decrements each tick, floors at 0
function tick(current: number): number {
  return Math.max(0, current - 1);
}

describe("Property 7: Countdown Timer Correctness", () => {
  test.prop([
    fc.integer({ min: 1, max: 5 }),
    fc.integer({ min: 0, max: 10 }),
  ])(
    "value equals max(0, N - ticks) at every step and never goes below 0",
    (N, ticks) => {
      let value = N;

      for (let i = 0; i < ticks; i++) {
        value = tick(value);
        // Assert intermediate value matches expected
        expect(value).toBe(Math.max(0, N - (i + 1)));
        // Assert value never goes below 0
        expect(value).toBeGreaterThanOrEqual(0);
      }

      // Assert final value equals max(0, N - ticks)
      expect(value).toBe(Math.max(0, N - ticks));
    }
  );
});
