#!/bin/bash

# Start all RFID app components

set -e

# Colors for output
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo -e "${GREEN}Starting RFID Library System...${NC}"

# Activate venv
source .venv/bin/activate

# Install backend deps if needed
if [ ! -d ".venv/lib/python3.13/site-packages/fastapi" ]; then
    echo -e "${YELLOW}Installing backend dependencies...${NC}"
    pip install -r backend/requirement.txt
fi

# Default key paths (override via env vars if needed)
KIOSK_PRIVATE_KEY_PATH="${KIOSK_PRIVATE_KEY_PATH:-$(pwd)/kiosk_private.pem}"
READER_ID="${READER_ID:-kiosk-01}"
QR_INTERVAL="${QR_INTERVAL:-3}"  # seconds between QR regenerations; override e.g. QR_INTERVAL=10

# Abort if private key is missing
if [ ! -f "$KIOSK_PRIVATE_KEY_PATH" ]; then
    echo -e "${RED}ERROR: Private key not found at $KIOSK_PRIVATE_KEY_PATH${NC}"
    echo -e "${YELLOW}Run this first:  python scripts/manage_keys.py --generate --output-dir .${NC}"
    exit 1
fi

# Function to cleanup on exit
cleanup() {
    echo -e "\n${YELLOW}Shutting down...${NC}"
    kill $BACKEND_PID $SIGNING_PID $FRONTEND_PID 2>/dev/null
    deactivate
    exit 0
}
trap cleanup SIGINT SIGTERM

# Start backend (port 8000)
echo -e "${GREEN}Starting backend on port 8000...${NC}"
uvicorn backend.main:app --reload --port 8000 &
BACKEND_PID=$!

# Start signing service (port 8001)
echo -e "${GREEN}Starting signing service on port 8001...${NC}"
KIOSK_PRIVATE_KEY_PATH="$KIOSK_PRIVATE_KEY_PATH" \
READER_ID="$READER_ID" \
QR_INTERVAL="$QR_INTERVAL" \
ACTIVE_BOOKS_PATH="$(pwd)/active_books.json" \
python -m backend.signing_service &
SIGNING_PID=$!

# Start frontend (port 3000)
echo -e "${GREEN}Starting frontend on port 3000...${NC}"
cd frontend && NEXT_PUBLIC_QR_INTERVAL="$QR_INTERVAL" npm run dev &
FRONTEND_PID=$!
cd ..

echo -e "${GREEN}All services started!${NC}"
echo -e "  Backend:        http://localhost:8000"
echo -e "  Signing service: http://localhost:8001"
echo -e "  Frontend:       http://localhost:3000"
echo -e "  Reader ID:      $READER_ID"
echo -e "  QR interval:    ${QR_INTERVAL}s"
echo -e "  Private key:    $KIOSK_PRIVATE_KEY_PATH"
echo -e "\n${YELLOW}Press Ctrl+C to stop all services${NC}"

# Wait for all background processes
wait $BACKEND_PID $SIGNING_PID $FRONTEND_PID
