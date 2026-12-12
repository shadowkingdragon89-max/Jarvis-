#!/usr/bin/env bash
# J.A.R.V.I.S. one-command setup (GitHub Codespaces / Linux)
# Installs Ollama + the AI model, asks for your password, starts Jarvis.
set -e
cd "$(dirname "$0")"

echo "=== J.A.R.V.I.S. setup ==="
echo "Step 1 of 4: Installing Ollama..."
curl -fsSL https://ollama.com/install.sh | sh

echo "Step 2 of 4: Installing Jarvis parts..."
npm install better-sqlite3

echo "Step 3 of 4: Starting Ollama and downloading the AI model..."
echo "This takes a few minutes the first time."
export OLLAMA_KEEP_ALIVE=24h
if ! curl -s http://127.0.0.1:11434/api/tags > /dev/null 2>&1; then
  nohup ollama serve > /tmp/ollama.log 2>&1 &
  sleep 5
fi
ollama pull qwen2.5:3b

echo "Step 4 of 4: Your Jarvis password"
echo "Pick a long password, like a sentence with numbers."
echo "This is your login. Do not share it with anyone."
while true; do
  read -r -p "Jarvis password: " JARVIS_ACCESS_TOKEN
  if [ "${#JARVIS_ACCESS_TOKEN}" -ge 20 ]; then
    break
  fi
  echo "Too short. Use at least 20 characters."
done
export JARVIS_ACCESS_TOKEN
export HOST=0.0.0.0
export PC_TIMEOUT_MS=120000

echo ""
echo "Starting Jarvis..."
echo "When you see 'J.A.R.V.I.S. running', open the Ports tab,"
echo "set port 3000 to Public, and open the link on your phone."
echo ""
node jarvis-all-in-one.mjs
