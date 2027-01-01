# PacketScope

A local, web-based network packet analyzer built for learning, diagnostics, and internship defense. Capture live traffic from your own machine, upload and dissect `.pcap`/`.pcapng` files, inspect protocol layers and hex/ASCII dumps, visualize traffic metrics, and get plain-language alerts for possible port scans and traffic spikes.

> **Authorized Use Only:** Capture traffic exclusively on networks and devices you own or have explicit permission to monitor. PacketScope binds strictly to `127.0.0.1` and masks credentials and authorization headers automatically before storage, streaming, display, and export.

---

## Key Features

- **Live Capture Controls:** Select any local network interface; **Start**, **Pause**, **Resume**, **Stop**, and **Clear** captures with real-time packet, byte, and queue-drop counters.
- **Virtualized Packet Table:** Built with `@tanstack/react-virtual` to stay smooth with **10,000+ rows** (only visible DOM rows are rendered), keyboard navigation (`↑` / `↓`), and color-coded protocol badges (`TCP`, `UDP`, `DNS`, `HTTP`, `TLS`, `ICMP`, `ICMPv6`, `ARP`, `OTHER`).
- **Expandable Layer Tree & Hex/ASCII View:** Inspect `Ethernet II`, `ARP`, `IPv4`/`IPv6`, `ICMP`, `TCP`, `UDP`, `DNS`, `HTTP`, and `TLS` layers. Clicking any layer highlights its exact byte range in the synchronized hex/ASCII pane.
- **Filtering & Search:** Filter by protocol, IP (source or destination), port, and free-text search across packets, dashboards, and CSV exports.
- **Interactive Dashboard:** Recharts visualizations for **Protocol Distribution**, **Packets Per Second (PPS)**, **Bandwidth Over Time**, and **Top Source / Destination IPs**, with click-to-filter drill-down.
- **PCAP Upload & Safe Exports:** Upload `.pcap`/`.pcapng` files validated by extension, size (≤ 50 MB), and magic bytes. Export sessions as **credential-masked `.pcap`** or **formula-safe `.csv`**.
- **Explainable Alerts:** Sliding-window detection for **Possible Port Scans** (ignoring TCP reply false positives) and **Traffic Spikes**, each with plain-language explanations, evidence, adjustable thresholds, and acknowledgment state.
- **Responsive UI & Learning Aids:** Dark/light themes, sidebar navigation, plain-language glossary tooltips (`TermTooltip`), and dedicated error states for `npcap_missing` and `permission_denied`.

---

## Architecture

PacketScope runs as a **single-process ASGI server (Daphne)** using `InMemoryChannelLayer`, so **no Redis is required**.

```mermaid
flowchart LR
    NIC["Network Interface (Scapy)"] -->|"raw frame"| CAP["CaptureEngine (Background Thread)"]
    PCAP["Uploaded .pcap / .pcapng"] -->|"PcapReader"| PARSE["Packet Parser + Masker"]
    CAP -->|"put_nowait (drop counter if full)"| Q["Bounded Queue (maxsize=5000)"]
    Q -->|"batch drain (<=100 pkts / 100ms)"| WS_C["WebSocket Consumer"]
    WS_C --> PARSE
    PARSE -->|"masked layers + hex"| DET["Detection Engine (Port Scan / Spike)"]
    PARSE -->|"bulk_create"| DB[("SQLite (WAL mode)")]
    PARSE -->|"masked bytes"| STORE["Local PCAP Store"]
    DET --> DB
    WS_C -->|"InMemoryChannelLayer"| WS["WebSocket (/ws/capture/)"]
    DB --> REST["DRF REST API (/api/v1/)"]
    STORE --> REST
    WS --> UI["React + Vite Frontend"]
    REST --> UI
```

### How It Works (Module Guide)

| Module | Responsibility |
| --- | --- |
| `backend/packetscope/settings.py` | Localhost-only security (`127.0.0.1`), CORS/CSRF/WS origin allowlist, `InMemoryChannelLayer`, upload & queue limits. |
| `backend/packetscope/asgi.py` | Routes HTTP to Django/DRF and `/ws/capture/` to Channels wrapped in `OriginValidator`. |
| `backend/analyzer/interfaces.py` | Discovers NICs via Scapy and translates OS/driver failures into `npcap_missing` / `permission_denied`. |
| `backend/analyzer/masking.py` | **Equal-length `*` masking** for HTTP `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, form secrets (`password`, `token`, `secret`, `api_key`), and FTP `PASS`. Preserves byte offsets! |
| `backend/analyzer/parser.py` | Dissects Scapy packets into summary rows, expandable layer trees with exact `(offset, length)`, and masked raw hex. |
| `backend/analyzer/detector.py` | Sliding-window port-scan detector (skips TCP `SYN-ACK`/`RST-ACK`/`RST` replies to prevent false positives) and baseline-ratio traffic-spike detector. |
| `backend/analyzer/pcap_io.py` | Validates uploads (extension, size, magic bytes), streams with `PcapReader`, saves masked `.pcap` copies, and cleans raw uploads. |
| `backend/analyzer/capture.py` | Thread-safe `CaptureEngine` producer (Scapy `sniff(store=False)`) feeding a bounded queue, with `drain_batch()` persisting & running live detection. |
| `backend/analyzer/consumers.py` | Django Channels WebSocket consumer draining the bounded queue every `100 ms` under a single-drainer lock and broadcasting to all tabs. |
| `backend/analyzer/views.py` | DRF REST endpoints, SQLite-aggregated metrics, alert rules, masked `.pcap` download, and formula-safe streaming `.csv` export. |

---

## Tech Stack

- **Frontend:** React 19 (Vite), Tailwind CSS, Recharts, React Router, `@tanstack/react-virtual`, `lucide-react`
- **Backend:** Django 5.2, Django REST Framework, Django Channels, Daphne (single process)
- **Packet Processing:** Scapy 2.8
- **Database:** SQLite with Write-Ahead Logging (`WAL`) mode

---

## Setup Instructions

### Prerequisites
- **Python 3.11+** (tested with Python 3.12.10)
- **Node.js 20+** and **npm** (tested with Node 22.17.1)
- Packet capture driver (required for **live capture only** — PCAP upload works without it):
  - **Windows:** [Npcap](https://npcap.com/) installed with **“Install Npcap in WinPcap API-compatible Mode”** checked.
  - **Linux:** `libpcap` (`sudo apt install libpcap-dev` on Debian/Ubuntu).

### Windows Setup

```powershell
# 1. Backend virtual environment & packages
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 2. Apply migrations & generate safe synthetic sample PCAPs
.\.venv\Scripts\python.exe manage.py migrate
.\.venv\Scripts\python.exe scripts\generate_samples.py

# 3. Start Daphne bound strictly to 127.0.0.1
#    (Run this terminal as Administrator if you want to capture live traffic)
.\.venv\Scripts\daphne.exe -b 127.0.0.1 -p 8000 packetscope.asgi:application
```

In a second terminal:

```powershell
# 4. Frontend install & dev server (bound to 127.0.0.1:5173)
cd frontend
npm install
npm run dev
```

Open **http://127.0.0.1:5173** in your browser.

### Linux Setup

```bash
# 1. Install system capture library (Debian/Ubuntu)
sudo apt update && sudo apt install -y python3-venv libpcap-dev

# 2. Backend virtual environment & packages
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 3. Grant packet capture permissions WITHOUT running the whole server as root
sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f .venv/bin/python)"

# 4. Migrate, generate samples, and start Daphne (localhost only)
python manage.py migrate
python scripts/generate_samples.py
daphne -b 127.0.0.1 -p 8000 packetscope.asgi:application
```

In a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Open **http://127.0.0.1:5173**.

---

## Sample PCAP Files

Generated with safe **RFC 5737** documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) and fake placeholder credentials:

| File | Purpose |
| --- | --- |
| `backend/samples/normal_web_dns.pcap` | ARP, ICMP ping, DNS query/response, TLS Client Hello, and HTTP GET/200/POST with dummy credentials to verify masking. |
| `backend/samples/port_scan_demo.pcap` | Single host scanning 25 TCP ports in ~3.5 seconds with realistic `RST-ACK` / `SYN-ACK` replies. |
| `backend/samples/traffic_spike_demo.pcap` | Quiet baseline (~5 pkt/s) followed by a sudden 220-packet burst in 1 second. |

Regenerate anytime with `python backend/scripts/generate_samples.py`.

---

## Running Tests

```powershell
# Backend unit & API integration tests
cd backend
.\.venv\Scripts\python.exe manage.py test analyzer -v 2

# Frontend production build verification
cd frontend
npm run build
```

---

## REST API & WebSocket Reference

### REST API (`http://127.0.0.1:8000/api/v1/`)

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/health/` | Server status, single-process mode, Npcap check, limits |
| `GET` | `/interfaces/` | Selectable NICs (`npcap_missing` / `permission_denied` handled) |
| `GET` | `/capture/status/` | Current live engine state & counters |
| `POST` | `/capture/{start,pause,resume,stop,clear}/` | Live capture lifecycle controls |
| `GET` | `/sessions/` | List saved live & uploaded sessions |
| `GET`/`DELETE` | `/sessions/{id}/` | Session metadata or delete session + stored PCAP |
| `POST` | `/pcaps/upload/` | Validate & ingest `.pcap` / `.pcapng` |
| `GET` | `/samples/` & `POST /samples/{file}/load/` | List/load synthetic sample captures |
| `GET` | `/sessions/{id}/packets/` | Paginated, filtered packets (`protocol`, `ip`, `port`, `search`, `offset`, `limit`) |
| `GET` | `/sessions/{id}/packets/{number}/` | Full layer tree, byte offsets & masked hex |
| `GET` | `/sessions/{id}/metrics/` | Dashboard aggregates (supports same filters) |
| `GET` | `/sessions/{id}/alerts/` | Session alerts (`rule_key`, `severity`, `acknowledged`) |
| `POST` | `/sessions/{id}/analyze/` | Re-run detection with current thresholds |
| `PATCH` | `/alerts/{id}/` | Acknowledge / restore alert |
| `GET` / `PATCH` | `/alert-rules/` / `/alert-rules/{rule_key}/` | Read or update detection thresholds |
| `GET` | `/sessions/{id}/export/pcap/` | Download credential-masked `.pcap` |
| `GET` | `/sessions/{id}/export/csv/` | Stream filtered, formula-safe `.csv` |

### WebSocket (`ws://127.0.0.1:8000/ws/capture/`)
- **Server → Client:** `session_state`, `packet_batch`, `alert_triggered`, `error`
- **Client → Server:** `{"type": "ping"}`, `{"type": "subscribe", "session_id": "..."}`, `{"type": "get_state"}`

---

## Security & Ethical Design

- **Localhost binding:** Daphne and Vite bind strictly to `127.0.0.1`. `ALLOWED_HOSTS`, `CORS_ALLOWED_ORIGINS`, `CSRF_TRUSTED_ORIGINS`, and WebSocket `OriginValidator` block untrusted origins.
- **Credential masking:** Equal-length `*` redaction hides secrets in packet summaries, layer trees, hex/ASCII dumps, WebSocket streams, and exported files.
- **Upload hardening:** Rejects disallowed extensions, empty files, oversized files (> 50 MB), and spoofed magic bytes; raw uploads are deleted after ingestion and stored captures use UUID filenames outside static serving.
- **CSV injection protection:** Neutralizes cells starting with `=`, `+`, `-`, `@`, tab, or CR.

---

## Screenshots

| Dashboard | Packet Inspector |
| --- | --- |
| ![Dashboard](docs/screenshots/dashboard.png) | ![Packet Inspector](docs/screenshots/packets.png) |

| Alerts | PCAP Files |
| --- | --- |
| ![Alerts](docs/screenshots/alerts.png) | ![PCAP Files](docs/screenshots/files.png) |

---

## Troubleshooting

- **`Npcap Driver Not Installed` (`npcap_missing`):** Install Npcap from [npcap.com](https://npcap.com/) on Windows with *WinPcap API-compatible Mode* enabled. Uploading `.pcap`/`.pcapng` files still works without Npcap.
- **`Capture Permission Denied` (`permission_denied`):** On Windows, restart the backend terminal as **Administrator**. On Linux, run `setcap cap_net_raw,cap_net_admin=eip` on your venv Python binary or launch with `sudo`.
- **Port 8000 or 5173 already in use:** Stop the previous Daphne/Vite process before restarting.
