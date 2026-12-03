"use client";

import { useState, useEffect } from "react";
import { QRCodeSVG } from "qrcode.react";
import nitcLogo from "../images/nitc_logo.svg";
import campusPhoto from "../images/nit.webp";
import type { QRPayload, ErrorPayload, KioskState, ReaderStatus, SigningServiceResponse } from "./types";

const rawQrInterval = Number(process.env.NEXT_PUBLIC_QR_INTERVAL ?? 5);
const QR_INTERVAL = Number.isFinite(rawQrInterval) && rawQrInterval > 0 ? rawQrInterval : 5;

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
  const [countdown, setCountdown] = useState<number>(QR_INTERVAL);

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

          // We have a prior payload; check if it has gone stale (>QR_INTERVAL seconds old)
          setLastPayloadTime((prevTime) => {
            if (prevTime !== null && Date.now() - prevTime > QR_INTERVAL * 1000) {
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
      if (Date.now() - lastPayloadTime > QR_INTERVAL * 1000) {
        setErrorMessage("QR payload is stale — signing service may be down.");
        setStatus("error");
      }
    }, 1000);

    return () => clearInterval(checkStale);
  }, [lastPayloadTime, status]);

  // ── Task 10.3: Reset countdown to QR_INTERVAL whenever nonce changes
  useEffect(() => {
    setCountdown(QR_INTERVAL);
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

  // Task 10.8: Status indicator presentation
  const readerStatusBadge: Record<ReaderStatus, { label: string; className: string }> = {
    connected:    { label: "Reader connected",    className: "connected" },
    scanning:     { label: "Reader scanning",     className: "scanning" },
    disconnected: { label: "Reader disconnected", className: "disconnected" },
  };
  const badge = readerStatusBadge[readerStatus];

  return (
    <main className="kiosk-page" style={{ backgroundImage: `url(${campusPhoto.src})` }}>
      <div className="kiosk-shell">
        <header className="masthead">
          <div className="identity">
            <img className="nitc-logo" src={nitcLogo.src} alt="National Institute of Technology Calicut emblem" />
            <div>
              <p className="institution">National Institute of Technology Calicut</p>
              <h1>Central Library</h1>
              <p className="station-title">Self-Checkout Station</p>
            </div>
          </div>
          <div className={`reader-status ${badge.className}`} role="status" aria-live="polite">
            <span className="status-dot" aria-hidden="true" />{badge.label}
          </div>
        </header>

        {readerStatus === "disconnected" && (
          <p className="connection-notice" role="alert">Reader disconnected. Please contact library staff.</p>
        )}

        <div className="ornament-divider" aria-hidden="true"><span>◆</span></div>

        <div className="content-grid">
          <section className="instructions" aria-labelledby="instructions-title">
            <p className="eyebrow">A simple guide</p>
            <h2 id="instructions-title">How to Check Out</h2>
            <ol className="steps">
              <li><span className="step-number">I</span><span>Place all books together on top of the scanner.</span></li>
              <li><span className="step-number">II</span><span>Scan the QR code using the NITC Library app.</span></li>
              <li><span className="step-number">III</span><span>Add or remove books from within the app.</span></li>
              <li><span className="step-number">IV</span><span>Complete checkout within the next 2 minutes.</span></li>
            </ol>
            <p className="help-note">Need help? Please ask the library staff.</p>
          </section>

          <section className="live-scan" aria-label="Live scan area">
            <div className="book-count" aria-live="polite">
              <span className="eyebrow">Books Currently on Scanner</span>
              <span className="count-number">{payload ? payload.items.length : 0}</span>
            </div>

            <div className="qr-frame">
              {/* Keep the QR on pure white with a quiet zone for reliable scanning. */}
              {status === "loading" ? (
                <p className="state-message">Loading checkout code…</p>
              ) : status === "error" && payload === null ? (
                <p className="state-message error-message">{errorMessage ?? "Failed to load QR payload."}</p>
              ) : payload !== null ? (
                <>
                  {payload.items.length === 0 ? (
                    <p className="state-message">No books detected. Place books on the scanner.</p>
                  ) : (
                    <QRCodeSVG className="qr-code" value={qrValue} size={280} level="M" />
                  )}
                  {payload.items.length > 0 && <span className="qr-caption">Refreshes in {countdown}s</span>}
                  {status === "error" && (
                    <p className="degraded-message">{errorMessage ?? "Service may be unavailable — showing last known QR."}</p>
                  )}
                </>
              ) : null}
              <span className="sync-caption">
                {payload && payload.items.length === 0 ? "Waiting for books…" : payload ? "QR synced with active stack" : ""}
              </span>
            </div>

            <div className="catalogue-card">
              <h3>Detected Tags</h3>
              <div className="tag-list" key={payload?.nonce ?? "empty"} aria-live="polite">
                {!payload || payload.items.length === 0 ? (
                  <p className="empty-tags">No books detected. Place books on the scanner.</p>
                ) : (
                  <>
                    {payload.items.slice(0, 20).map((bookId) => (
                      <div key={bookId} className="tag-entry">{bookId}</div>
                    ))}
                    {payload.items.length > 20 && <div className="tag-overflow">(+{payload.items.length - 20} more)</div>}
                  </>
                )}
              </div>
            </div>
          </section>
        </div>

        <footer className="kiosk-footer">NIT Calicut Central Library <span>·</span> Please return books on or before the due date.</footer>
      </div>
    </main>
  );
}
