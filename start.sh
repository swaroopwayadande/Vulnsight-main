
#!/bin/bash

# Keep terminal open and move to script directory
cd "$(dirname "$(readlink -f "$0")")" || exit 1

clear

echo "================================"
echo "       FASTAPI LAUNCHER"
echo "================================"

# Activate environment FIRST
echo "[*] Activating virtual environment..."

source .venv/bin/activate || {
    echo "[ERROR] Cannot activate .venv"
    exec bash
}

echo "[+] Environment activated"
echo "[+] Python: $(which python)"

# Check Uvicorn
echo "[*] Checking Uvicorn..."

python -m uvicorn --version || {
    echo "[ERROR] Uvicorn not installed in .venv"
    read -p "Press Enter to exit..."
    exit 1
}

# Start server
echo ""
echo "[+] Starting FastAPI..."
echo "[+] URL: http://127.0.0.1:8000"
echo "[+] Docs: http://127.0.0.1:8000/docs"
echo "[+] Press CTRL+C to stop"
echo "================================"

python -m uvicorn app.main:app \
    --host 127.0.0.1 \
    --port 8000 \
    --reload

echo ""
echo "[!] Server stopped."
read -p "Press Enter to close..."
