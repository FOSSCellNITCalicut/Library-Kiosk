import json
import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_methods=["GET"],
    allow_headers=["*"],
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ACTIVE_BOOKS_FILE = os.path.join(os.path.dirname(BASE_DIR), "active_books.json")

@app.get("/api/active-scan")
def get_active_scan():
    if not os.path.exists(ACTIVE_BOOKS_FILE):
        return {"count": 0, "epcs": []}
        
    try:
        with open(ACTIVE_BOOKS_FILE, "r") as f:
            data = json.load(f)
        epcs = data.get("books", [])
    except json.JSONDecodeError:
        epcs = []
        
    # Optional: If you have your SQLAlchemy DB set up, 
    # query your BookCopy model here to get real titles instead of just raw EPCs!
    
    return {
        "count": len(epcs),
        "epcs": epcs
    }