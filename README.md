# RFID Library Checkout Demo

The scanner writes book IDs into `active_books.json`. The FastAPI backend serves that file at `/api/active-scan`, and the Next.js page polls it every second to show the count, the IDs, and a QR code.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirement.txt qrcode
cd frontend && npm ci && cd ..
```

`qrcode` is only needed for the scanner script.

## Run

Use the start_all.sh script to start the application.

```bash
./start_all.sh
```

It starts the backend on 8000, frontend on 3000, and `rfid.py`, which polls the reader at `192.168.240.132:100`. Ctrl+C stops everything.

### Without a scanner

Comment out the reader lines in `start_all.sh` first:

```bash
# Start RFID reader
#echo -e "${GREEN}Starting RFID reader...${NC}"
#python rfid.py &
#RFID_PID=$!
```

Then edit `active_books.json`:

```json
{"books": ["63000", "092134"]}
```

The page picks it up within a second, no refresh needed.

### With the reader

Leave that line as-is. `rfid.py` rewrites `active_books.json` when tags change, so don't hand-edit it while running.

The frontend expects the backend on port 8000 (`frontend/app/page.tsx:19`); if that port is taken, use another port and update that URL.
