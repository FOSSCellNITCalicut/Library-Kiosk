# Secure RFID Library Kiosk

A production-grade self-service library checkout station. Books placed on an RFID reader are detected, cryptographically signed into a QR code, and displayed on a kiosk screen. Students scan the QR code with the library mobile app to check out books — no staff interaction required.

## Architecture

```
┌─ Kiosk Host ──────────────────────────────────┐
│  rfid.py          → active_books.json          │
│  Signing Service  → :8001  (127.0.0.1 only)   │
│  Next.js Frontend → :3000                      │
└───────────────────────────────────────────────┘
          ↕  POST /api/checkout
┌─ Backend Server ──────────────────────────────┐
│  FastAPI Backend  → :8000                      │
│  Kiosk Registry   (in-memory, reader_id → key) │
│  Nonce Store      (replay prevention, TTL 60s) │
└───────────────────────────────────────────────┘
```

**Security model:** Every QR payload is Ed25519-signed by the kiosk's private key. The backend verifies the signature, enforces a 5-second validity window, and rejects replayed nonces before allowing any Koha checkout call.

## Requirements

- Python 3.11+
- Node.js 18+

## Setup

### 1. Python environment

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirement.txt
```

### 2. Frontend dependencies

```bash
cd frontend && npm ci && cd ..
```

### 3. Generate a kiosk key pair (one-time)

```bash
python scripts/manage_keys.py --generate --output-dir .
```

This writes `kiosk_private.pem` (permissions `600`) and `kiosk_public.pem`. The private key is gitignored and must never be committed.

### 4. Register the kiosk with the backend (optional for local dev)

```bash
python scripts/manage_keys.py --register \
  --reader-id kiosk-01 \
  --public-key kiosk_public.pem \
  --backend-url http://localhost:8000
```

## Running

```bash
./start_all.sh
```

Starts all three services:

| Service | URL |
|---------|-----|
| FastAPI backend | http://localhost:8000 |
| Signing service | http://127.0.0.1:8001 |
| Next.js frontend | http://localhost:3000 |

Open **http://localhost:3000** in your browser.

Press `Ctrl+C` to stop everything.

### Simulating books (no physical RFID reader)

Add books by editing `active_books.json`:

```bash
cat > active_books.json << 'EOF'
{
  "time_window": 1,
  "timestamp": 1700000000,
  "books": ["63000", "09034", "12345"]
}
EOF
```

The UI updates within 2 seconds and displays a signed QR code. Remove all books:

```bash
cat > active_books.json << 'EOF'
{"time_window": 1, "timestamp": 1700000000, "books": []}
EOF
```

### With a physical RFID reader

`rfid.py` rewrites `active_books.json` when tags change. Leave `start_all.sh` as-is — the signing service picks up changes automatically.

## Running tests

### Python (backend, integration, smoke)

```bash
source .venv/bin/activate
pytest tests/ -v
```

Expected: **96 passed**

Run a specific group:

```bash
pytest tests/unit/ -v          # unit + property tests
pytest tests/integration/ -v   # end-to-end flow tests
pytest tests/smoke/ -v         # config sanity checks
```

### Frontend (Vitest + fast-check)

```bash
cd frontend && npx vitest --run
```

Expected: **3 test files, 11 tests passed**

## Project structure

```
├── backend/
│   ├── main.py              # FastAPI backend: /api/kiosks/register, /api/checkout
│   ├── signing_service.py   # Signing service: polls active_books.json, serves /api/qr-payload
│   ├── verification.py      # verify_qr_payload() — fail-fast Ed25519 verification
│   ├── nonce_store.py       # Replay-prevention nonce store (TTL 60s, cap 10k)
│   ├── audit_log.py         # Structured JSON audit logging
│   ├── book_parser.py       # active_books.json parser with validation
│   └── models.py            # Shared dataclasses (QRPayload, KioskEntry, …)
├── frontend/
│   └── app/
│       ├── page.tsx          # Kiosk UI: QR display, countdown, book list, status
│       ├── types.ts          # TypeScript interfaces for payload and state
│       └── helpers.ts        # Pure logic helpers (testable without React)
├── scripts/
│   └── manage_keys.py        # Key generation and kiosk registration CLI
├── tests/
│   ├── unit/                 # Unit + Hypothesis property tests
│   ├── integration/          # End-to-end flow tests (TestClient + mocked Koha)
│   └── smoke/                # Config sanity checks
├── active_books.json         # Written by rfid.py; read by signing service
├── rfid.py                   # RFID reader integration (optional hardware)
├── start_all.sh              # Starts backend + signing service + frontend
├── pytest.ini                # pytest config
└── kiosk_public.pem          # Ed25519 public key (safe to commit)
```

## Environment variables

| Variable | Required | Description |
|----------|----------|-------------|
| `KIOSK_PRIVATE_KEY_PATH` | Yes (signing service) | Path to `kiosk_private.pem` |
| `READER_ID` | Yes (signing service) | Kiosk identifier string, e.g. `kiosk-01` |
| `QR_INTERVAL` | No | QR regeneration interval in seconds (default `5`) |
| `ACTIVE_BOOKS_PATH` | No | Path to `active_books.json` (defaults to `active_books.json`) |

`start_all.sh` sets all four automatically using the key generated in setup step 3. To change the QR interval without editing any code:

```bash
QR_INTERVAL=10 ./start_all.sh   # regenerate every 10 seconds
QR_INTERVAL=2  ./start_all.sh   # regenerate every 2 seconds (faster for testing)
```

## Security notes
- The signing service binds to `127.0.0.1:8001` only — it is never externally reachable.
- Ed25519 signatures provide tamper-evidence: any modification to a QR payload invalidates it.
- Each payload contains a unique nonce; the backend rejects any reused nonce (replay prevention).
- Payloads expire after 5 seconds; the backend rejects anything outside that window.
- Student IDs are SHA-256 hashed before appearing in audit logs.
