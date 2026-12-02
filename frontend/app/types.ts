// QR Payload returned by the Signing Service on success
export interface QRPayload {
  version: number;        // Always 1
  reader_id: string;      // Kiosk identifier
  items: string[];        // Deduplicated 5-digit Book_IDs; may be empty
  issued_at: number;      // Unix timestamp (seconds)
  nonce: string;          // Base64url string, ≥22 chars
  signature: string;      // Base64url Ed25519 signature
  qr_interval: number;    // QR regeneration interval in seconds (default 5)
}

// Error payload returned by the Signing Service on failure
export interface ErrorPayload {
  error: string;          // e.g., "signing_service_unavailable"
  detail: string;         // Human-readable reason
}

// Combined type for what the Signing Service endpoint may return
export type SigningServiceResponse = QRPayload | ErrorPayload;

// Frontend connection/reader status
export type ReaderStatus = "connected" | "scanning" | "disconnected";

// Frontend application state
export interface KioskState {
  status: "loading" | "connected" | "error";
  payload: QRPayload | null;
  errorMessage: string | null;
  countdown: number;              // Seconds remaining (0–5)
  readerStatus: ReaderStatus;
  lastPayloadTime: number | null; // Unix timestamp (ms) of last successful payload fetch
}
