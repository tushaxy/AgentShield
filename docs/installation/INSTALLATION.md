# AgentShield Installation & Packaging Guide

## Option 1: Local Proxy + Web Dashboard (Development)

### 1. Backend
```bash
cd agentshield/backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

### 2. Seed Live Demo Scenarios & Run Multi-Seed Benchmarks
```bash
cd agentshield
backend\.venv\Scripts\python.exe scripts\seed_demo.py
```

### 3. Frontend
```bash
cd agentshield/frontend
npm install
npm run dev
```
Open `http://localhost:3000`.

---

## Option 2: Standalone Windows Desktop App (`AgentShield.exe`)

AgentShield includes a native Windows desktop shell (`desktop/launcher.py`) powered by Edge WebView2 (`pywebview`), a Windows System Tray control (`pystray`), and the embedded FastAPI security gateway serving the exported Next.js UI.

### Build the `.exe`
```powershell
cd agentshield
backend\.venv\Scripts\python.exe desktop\build_exe.py
```
This outputs `agentshield/dist/AgentShield.exe`.

### Run the Desktop App
Double-click `agentshield/dist/AgentShield.exe`.
- Persistent user state (`agentshield.db`, `.dev_keys.json`, and `sandbox_workspace/`) is stored under `%LOCALAPPDATA%\AgentShield`.
- Toggle **Protection ON / PAUSED** from either the top navigation bar or the Windows System Tray icon.

---

## Option 3: Docker Compose Deployment (PostgreSQL + Redis + Backend + Frontend)
```bash
cd agentshield
cp .env.example .env
docker compose up --build
```
