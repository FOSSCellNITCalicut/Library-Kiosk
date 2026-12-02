"use client";

import { useState, useEffect } from "react";
import { QRCodeSVG } from "qrcode.react";
import type { QRPayload, ErrorPayload, KioskState, ReaderStatus, SigningServiceResponse } from "./types";

// Type guard: if the response has an "error" field it is an ErrorPayload
function isErrorPayload(data: SigningServiceResponse): data is ErrorPayload {
  return "error" in data;
}

// Task 10.8: Derive ReaderStatus from fetch status and payload
function deriveReaderStatus(
  status: KioskState["status"],
  payload: QRPayload | null
): ReaderStatus {
  if (status === "loading") return "disconnected";
  if (status === "error") return "disconnected";
  // status === "connected"
  if (payload && payload.items.length > 0) return "connected";
  return "scanning";
}

export default function LibrarianDemoPage() {
  const [payload, setPayload] = useState<QRPayload | null>(null);
  const [lastPayloadTime, setLastPayloadTime] = useState<number | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [status, setStatus] = useState<KioskState["status"]>("loading");
  const [countdown, setCountdown] = useState<number>(5);

  // ── Task 10.8: Derive readerStatus from status + payload ─────────────────
  const readerStatus: ReaderStatus = deriveReaderStatus(status, payload);

  // ── Task 10.2: Poll GET /api/qr-payload every 1 second ──────────────────────
  useEffect(() => {
    const poll = async () => {
      try {
        const res = await fetch("http://localhost:8001/api/qr-payload");
        const data: SigningServiceResponse = await res.json();

        if (isErrorPayload(data)) {
          // Signing service returned a structured error — include detail (Req 3.7)
          setErrorMessage(data.detail);
          setStatus("error");
        } else {
          // Successful QRPayload
          setPayload(data);
          setLastPayloadTime(Date.now());
          setErrorMessage(null);
          setStatus("connected");
        }
      } catch (err) {
        // Network / fetch failure
        console.error("Failed to fetch QR payload", err);

        setPayload((prevPayload) => {
          if (prevPayload === null) {
            // First-load failure — show error immediately
            setErrorMessage("Unable to reach signing service.");
            setStatus("error");
            return null;
          }

          // We have a prior payload; check if it has gone stale (>5 s old)
          setLastPayloadTime((prevTime) => {
            if (prevTime !== null && Date.now() - prevTime > (payload?.qr_interval ?? 5) * 1000) {
              setErrorMessage("QR payload is stale — signing service may be down.");
              setStatus("error");
            }
            return prevTime; // keep unchanged
          });

          return prevPayload; // retain cached payload
        });
      }
    };

    // Initial fetch
    poll();

    const interval = setInterval(poll, 1000);
    return () => clearInterval(interval);
  }, []);

  // ── Stale check: re-evaluate stale state whenever lastPayloadTime or status changes
  useEffect(() => {
    if (lastPayloadTime === null) return;
    if (status === "error") return; // already in error — don't thrash

    const checkStale = setInterval(() => {
      if (Date.now() - lastPayloadTime > (payload?.qr_interval ?? 5) * 1000) {
        setErrorMessage("QR payload is stale — signing service may be down.");
        setStatus("error");
      }
    }, 1000);

    return () => clearInterval(checkStale);
  }, [lastPayloadTime, status]);

  // ── Task 10.3: Reset countdown to payload's qr_interval whenever nonce changes
  useEffect(() => {
    setCountdown(payload?.qr_interval ?? 5);
  }, [payload?.nonce]);

  // ── Task 10.3: Tick countdown down by 1 each second, floor at 0 ─────────────
  useEffect(() => {
    const tick = setInterval(() => {
      setCountdown((prev) => Math.max(0, prev - 1));
    }, 1000);
    return () => clearInterval(tick);
  }, []);

  // QR code value: full signed JSON payload (Task 10.5)
  const qrValue = payload ? JSON.stringify(payload) : "";

  // Task 10.8: Status badge config
  const readerStatusBadge: Record<ReaderStatus, { icon: string; label: string; className: string }> = {
    connected:    { icon: "🟢", label: "Connected",    className: "bg-green-50 border-green-200 text-green-700" },
    scanning:     { icon: "🔵", label: "Scanning",     className: "bg-blue-50 border-blue-200 text-blue-700" },
    disconnected: { icon: "🔴", label: "Disconnected", className: "bg-red-50 border-red-200 text-red-700" },
  };
  const badge = readerStatusBadge[readerStatus];

  return (
    <main className="min-h-screen bg-gray-50 flex flex-col items-center justify-center p-8">
      <div className="bg-white shadow-xl rounded-2xl p-8 max-w-md w-full text-center border border-gray-100">

        <h1 className="text-2xl font-bold text-gray-800 mb-2">
          RFID Library Checkout Demo
        </h1>
        <p className="text-sm text-gray-500 mb-4">
          Place books on the reader to update scan state
        </p>

        {/* Task 10.8: RFID Reader Connection Status Badge (Req 3.6) */}
        <div className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-full border text-sm font-medium mb-6 ${badge.className}`}>
          <span>{badge.icon}</span>
          <span>{badge.label}</span>
        </div>

        {/* Live Book Counter Badge */}
        <div className="bg-blue-50 border border-blue-100 rounded-xl p-4 mb-6">
          <span className="text-sm font-medium text-blue-600 block">
            Books Currently on Scan
          </span>
          <span className="text-4xl font-extrabold text-blue-700">
            {payload ? payload.items.length : 0}
          </span>
        </div>

        {/* Dynamic QR Code Section (Tasks 10.5, 10.8) */}
        <div className="flex flex-col items-center justify-center bg-gray-50 p-6 rounded-xl border border-gray-200 mb-6">

          {/* Task 10.8: Loading state — show spinner before first payload (Req 3.8) */}
          {status === "loading" ? (
            <p className="text-gray-400 italic py-8 text-lg">⏳ Loading…</p>

          ) : status === "error" && payload === null ? (
            /* Task 10.8: Error on first load — no prior QR available (Req 3.7) */
            <p className="text-red-500 italic py-8">
              {errorMessage ?? "Failed to load QR payload."}
            </p>

          ) : payload !== null ? (
            <>
              {/* Task 10.5: Show QR only when items non-empty; "No books detected" otherwise (Req 3.1, 2.6) */}
              {payload.items.length === 0 ? (
                <div className="py-8 text-center">
                  <p className="text-gray-500 text-base font-medium">No books detected</p>
                  <p className="text-gray-400 text-sm mt-1">Place books on the RFID reader</p>
                </div>
              ) : (
                <>
                  <div className="bg-white p-3 rounded-lg shadow-sm">
                    {/* Task 10.5: QRCodeSVG with full JSON payload, minimum 200×200 px (Req 3.1) */}
                    <QRCodeSVG value={qrValue} size={200} level="M" />
                  </div>
                  {/* Countdown timer */}
                  <span className="text-sm font-medium text-blue-600 mt-3">
                    Refreshes in: {countdown}s (every {payload.qr_interval ?? 5}s)
                  </span>
                </>
              )}

              {/* Task 10.8: Stale / degraded state warning when error but prior payload cached */}
              {status === "error" && (
                <p className="text-yellow-600 text-xs mt-2 italic">
                  {errorMessage ?? "Service may be unavailable — showing last known QR."}
                </p>
              )}
            </>
          ) : null}

          <span className="text-xs text-gray-400 mt-3 font-mono">
            {payload && payload.items.length === 0
              ? "Waiting for books…"
              : payload
              ? "QR Synced with Active Stack"
              : ""}
          </span>
        </div>

        {/* Task 10.6: Book ID list — up to 20 items with overflow indicator (Req 3.5) */}
        <div className="text-left bg-gray-900 text-gray-200 p-4 rounded-xl font-mono text-xs overflow-x-auto max-h-32">
          <p className="text-gray-400 mb-1 border-b border-gray-800 pb-1">Detected Tags:</p>
          {!payload || payload.items.length === 0 ? (
            <p className="text-gray-500 italic py-1">No items detected</p>
          ) : (
            <>
              {payload.items.slice(0, 20).map((bookId, idx) => (
                <div key={idx} className="py-0.5 text-green-400">
                  › {bookId}
                </div>
              ))}
              {/* Task 10.6: Overflow indicator when more than 20 items (Req 3.5) */}
              {payload.items.length > 20 && (
                <div className="py-0.5 text-gray-500 italic">
                  (+{payload.items.length - 20} more)
                </div>
              )}
            </>
          )}
        </div>

      </div>
    </main>
  );
}
