
**Network & Packet Forensics Platform** for Cyber Crime Branch, Ahmedabad City Police.


---

## Features

| Feature | Details |
|---|---|
| **Live Capture** | Real-time packet decode via Scapy — DNS, HTTP, TLS SNI, ARP, ICMP — streamed over WebSocket |
| **IO Graph** | Per-second packets/bytes chart (Wireshark-style) |
| **Zeek Analysis** | conn, dns, http, ssl, files, weird, notice, x509, ssh logs from Zeek 8 |
| **Deep DPI** | 3-tier: dpkt (speed) → Scapy (protocol layers) → tshark (5000+ Wireshark dissectors) |
| **Session Reconstruction** | HTTP req/resp pairing, DNS query/response, TLS sessions, TCP stream follow |
| **Endpoints View** | Per-IP bytes sent/recv, packet counts, unique ports (Wireshark Endpoints) |
| **Protocol Hierarchy** | Nested protocol tree with percentages |
| **TLS JA3/JA3S** | Fingerprint malware TLS without decryption |
| **ML Detection** | Isolation Forest anomaly + Random Forest classifier |
| **Signature Rules** | 10 YAML-based rules: port scan, brute force, DNS tunnel, beaconing, exfil |
| **Case Management** | Evidence chain-of-custody, case notes, PDF reports |
| **Alerts** | Real-time WebSocket push, MITRE ATT&CK mapping |

---

## Requirements

| Dependency | Version | Install |
|---|---|---|
| Python | 3.10+ | system |
| Node.js | 18+ | system |
| Docker | 24+ | system |
| Zeek | 8.x | see below |
| tshark | 3.6+ | `sudo apt install tshark` |

---

## Installation

> **Linux (Ubuntu 22.04)** instructions are in the main section below.
> **Windows** instructions are in the [Windows Setup](#windows-setup) section at the bottom.

### 1. Clone

```bash
git clone <repo-url>
cd kanad-hackathon
```

### 2. Install Zeek 8

```bash
echo 'deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/ /' | sudo tee /etc/apt/sources.list.d/security:zeek.list
curl -fsSL https://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/Release.key | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null
sudo apt-get update && sudo apt-get install -y zeek tshark
```

### 3. Python backend

```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 4. Create `.env`

```bash
cp .env.example .env   # or create manually:
cat > .env << 'EOF'
APP_NAME="NetForensics"
DEBUG=true
SECRET_KEY="change-this-in-production"
ACCESS_TOKEN_EXPIRE_MINUTES=480
DATABASE_URL=postgresql://netforensics:netforensics123@localhost:5432/netforensics_db
REDIS_URL=redis://localhost:6379/0
PCAP_STORAGE_PATH=/absolute/path/to/kanad-hackathon/backend/pcap_store
MODEL_STORE_PATH=/absolute/path/to/kanad-hackathon/backend/saved_models
ELASTICSEARCH_ENABLED=false
MINIO_ENABLED=false
CORS_ORIGINS=["http://localhost:3000"]
EOF
```

> Update `PCAP_STORAGE_PATH` and `MODEL_STORE_PATH` to your absolute paths.

### 5. Frontend

```bash
cd frontend
npm install
```

### 6. Live capture permission (once)

Required so Python can sniff packets without running as root:

```bash
sudo setcap cap_net_raw+eip /usr/bin/python3.10
```

---

## Running

Open **4 terminals** inside `kanad-hackathon/`:

### Terminal 1 — Infrastructure (PostgreSQL + Redis)

```bash
docker compose -f infra.yml up -d
```

### Terminal 2 — Backend API

```bash
cd backend
source venv/bin/activate
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

First run automatically:
- Creates all database tables
- Seeds default admin account: `admin` / `admin@123`

### Terminal 3 — Celery Worker

```bash
cd backend
source venv/bin/activate
celery -A app.celery_app worker --loglevel=info -Q pcap,detection,ml,reports -c 4
```

### Terminal 4 — Frontend

```bash
cd frontend
npm run dev
```

---

## Access

| Service | URL |
|---|---|
| **Platform UI** | http://localhost:3000 |
| **API docs (Swagger)** | http://localhost:8000/docs |
| **Health check** | http://localhost:8000/api/health |

**Default login:** `admin` / `admin@123`

---

## Usage

### Upload a PCAP
1. Go to **PCAP Analysis** → Upload PCAP
2. Analysis runs automatically (DPI + Zeek)
3. Click **"Run Zeek"** inside the Zeek Analysis tab if not already triggered
4. Browse tabs: Packet Inspector → DPI Sessions → Protocol Stats → **Zeek Analysis** → **IO Graph** → **Endpoints**

### Live Capture
1. Go to **Live Capture**
2. Select interface, optionally add BPF filter (e.g. `tcp port 80`)
3. Click **Start Capture**
4. Real-time dashboard appears: live packet table, protocol donut, IO graph, DNS/HTTP/TLS/Alerts tabs
5. Click **Stop Capture** — full DPI + Zeek analysis queued automatically

### Alerts & Cases
- Alerts fire in real-time during live capture (port scan, etc.) and after PCAP analysis
- Link alerts to Cases, add notes, attach evidence, export PDF report

---

## Architecture

```
┌─────────────────────┐    WebSocket /ws/live/{id}
│   Frontend (React)  │◄──────────────────────────────┐
│   Vite + Ant Design │                               │
└────────┬────────────┘                               │
         │ REST /api/*                                │
┌────────▼────────────┐    ┌──────────────────────┐  │
│  FastAPI Backend    │    │   Celery Workers (4)  │  │
│  uvicorn port 8000  │    │   - PCAP DPI pipeline │  │
└────────┬────────────┘    │   - Zeek analysis     │  │
         │                 │   - ML detection      │  │
   ┌─────┴──────┐          └──────────┬───────────┘  │
   │ PostgreSQL │◄─────────────────────┘              │
   │   Redis    │                                     │
   └────────────┘                                     │
                                                      │
┌──────────────────────────────────────────────────┐  │
│  Live Capture (Scapy AsyncSniffer)               │──┘
│  RealtimeProcessor → decoded packets → WS queue  │
└──────────────────────────────────────────────────┘

Analysis Pipeline (per PCAP):
  dpkt → SessionReconstructor → FlowAggregator
    → SignatureEngine → ML (IsolationForest + RandomForest)
    → Zeek 8 (conn/dns/http/ssl/files/weird/notice)
    → PostgreSQL + JSON cache
```

---

## API Reference

| Endpoint | Description |
|---|---|
| `POST /api/auth/login` | Get JWT token |
| `POST /api/pcap/upload` | Upload PCAP for analysis |
| `GET /api/pcap/{id}/packets` | Packet inspector with filters |
| `GET /api/pcap/{id}/proto-stats` | Protocol breakdown, top talkers, JA3 |
| `GET /api/pcap/{id}/sessions` | HTTP/DNS/TLS/TCP session reconstruction |
| `GET /api/pcap/{id}/io-graph` | Per-second traffic time series |
| `GET /api/pcap/{id}/endpoints` | Wireshark-style endpoints table |
| `GET /api/pcap/{id}/protocol-hierarchy` | Protocol tree with percentages |
| `GET /api/pcap/{id}/hexdump/{n}` | Wireshark hex dump for packet N |
| `GET /api/pcap/{id}/follow-stream` | TCP stream follow |
| `POST /api/zeek/{id}/run` | Trigger Zeek analysis |
| `GET /api/zeek/{id}/status` | Check Zeek results availability |
| `GET /api/zeek/{id}/{log}` | Zeek log: conn/dns/http/ssl/files/weird/notice |
| `POST /api/capture/start` | Start live capture |
| `POST /api/capture/stop/{id}` | Stop capture + queue analysis |
| `WS /ws/live/{id}` | Real-time packet + stats stream |
| `GET /api/alerts/` | List alerts with filters |
| `GET /api/dashboard/summary` | Dashboard stats |

---

## Windows Setup

> **Option A (Recommended): WSL2** — run Ubuntu inside Windows, follow the Linux steps above exactly.
> **Option B: Native Windows** — instructions below.

### Option A — WSL2 (Recommended)

WSL2 gives a full Ubuntu environment on Windows. Everything works identically to Linux.

**Enable WSL2** (PowerShell as Administrator):
```powershell
wsl --install
# Restart PC, then open the Ubuntu app from Start menu
# Then follow the Linux installation steps above
```

Access the UI at **http://localhost:3000** from your Windows browser.

> Live capture in WSL2 requires a USB NIC passed through to WSL2. For PCAP file analysis, upload directly — no passthrough needed.

---

### Option B — Native Windows

#### Prerequisites

| Tool | Where to get |
|---|---|
| Python 3.11 | https://www.python.org/downloads/ — tick **"Add Python to PATH"** |
| Node.js 18+ | https://nodejs.org |
| Docker Desktop | https://www.docker.com/products/docker-desktop/ |
| **Npcap** | https://npcap.com/#download — tick **"WinPcap API-compatible Mode"** |
| Wireshark (includes tshark) | https://www.wireshark.org/download.html |
| Zeek 8 | https://github.com/zeek/zeek/wiki/Binary-Packages (Windows MSI) |
| Git | https://git-scm.com/download/win |

After installing, add to system **PATH**:
- `C:\Program Files\Wireshark\`
- `C:\Program Files\Zeek\bin\`

Verify in a new terminal:
```powershell
tshark --version
zeek --version
```

#### 1. Clone

```powershell
git clone <repo-url>
cd kanad-hackathon
```

#### 2. Python backend

```powershell
cd backend
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

#### 3. Create `.env`

Create `backend\.env` with Notepad or VS Code:

```ini
APP_NAME=NetForensics
DEBUG=true
SECRET_KEY=change-this-in-production
ACCESS_TOKEN_EXPIRE_MINUTES=480
DATABASE_URL=postgresql://netforensics:netforensics123@localhost:5432/netforensics_db
REDIS_URL=redis://localhost:6379/0
PCAP_STORAGE_PATH=C:/kanad-hackathon/backend/pcap_store
MODEL_STORE_PATH=C:/kanad-hackathon/backend/saved_models
ELASTICSEARCH_ENABLED=false
MINIO_ENABLED=false
CORS_ORIGINS=["http://localhost:3000"]
```

> Use forward slashes (`/`) in paths, not backslashes.

#### 4. Frontend

```powershell
cd ..\frontend
npm install
```

#### 5. Start infrastructure

```powershell
docker compose -f infra.yml up -d
```

#### 6. Run (4 terminals)

**Terminal 1 — Backend**
```powershell
cd backend
venv\Scripts\activate
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

**Terminal 2 — Celery Worker**

Windows requires the `eventlet` pool:
```powershell
cd backend
venv\Scripts\activate
pip install eventlet
celery -A app.celery_app worker --loglevel=info -Q pcap,detection,ml,reports -c 4 -P eventlet
```

**Terminal 3 — Frontend**
```powershell
cd frontend
npm run dev
```

Open **http://localhost:3000** — login: `admin` / `admin@123`

#### 7. Live capture on Windows

Either run the backend **as Administrator**, or enable non-admin capture in Npcap:

1. Start → search "Npcap" → open Npcap settings
2. Check **"Allow limited users to capture packets"**
3. Restart the backend — no Administrator needed

#### Windows vs Linux differences

| Feature | Linux | Windows |
|---|---|---|
| PCAP upload + Zeek analysis | ✅ | ✅ |
| Live capture | ✅ `setcap` once | ✅ Npcap (Admin or enable non-admin) |
| Celery | default pool | add `-P eventlet` |
| Zeek path | `/opt/zeek/bin/zeek` | update `ZEEK_BIN` in `zeek_runner.py` |

> **Zeek path on Windows:** open `backend/app/capture/zeek_runner.py` and change `ZEEK_BIN` to your actual Zeek path, e.g. `C:/Program Files/Zeek/bin/zeek.exe`.

---

## Team

Built for **Kanad Hackathon** — Cyber Crime Branch, Ahmedabad City Police.
