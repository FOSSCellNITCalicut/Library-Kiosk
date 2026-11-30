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

# Function to cleanup on exit
cleanup() {
    echo -e "\n${YELLOW}Shutting down...${NC}"
    kill $BACKEND_PID $RFID_PID $FRONTEND_PID 2>/dev/null
    deactivate
    exit 0
}
trap cleanup SIGINT SIGTERM

# Start backend
echo -e "${GREEN}Starting backend on port 8000...${NC}"
uvicorn backend.main:app --reload --port 8000 &
BACKEND_PID=$!

# Start RFID reader
#echo -e "${GREEN}Starting RFID reader...${NC}"
#python rfid.py &
#RFID_PID=$!

# Start frontend
echo -e "${GREEN}Starting frontend on port 3000...${NC}"
cd frontend && npm run dev &
FRONTEND_PID=$!
cd ..

echo -e "${GREEN}All services started!${NC}"
echo -e "  Backend:  http://localhost:8000"
echo -e "  Frontend: http://localhost:3000"
echo -e "  RFID:     Running (check terminal output)"
echo -e "\n${YELLOW}Press Ctrl+C to stop all services${NC}"

# Wait for all background processes
wait $BACKEND_PID $RFID_PID $FRONTEND_PID
