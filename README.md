# Diameter Server — Python

A lightweight Diameter protocol server written in pure Python (stdlib only).  
Designed for lab testing, protocol simulation, and SMSc / IMS charging integration.

---

## Features

| Capability | Detail |
|---|---|
| **Protocol** | RFC 6733 / 3GPP TS 32.299 |
| **Transport** | TCP (port 3868) |
| **Messages** | CER/CEA · DWR/DWA · DPR/DPA · CCR/CCA |
| **Credit-Control** | INITIAL · UPDATE · TERMINATION request types |
| **AVP decoding** | 80+ standard AVPs + 3GPP Sh/Gy + Ericsson vendor (193) |
| **Error injection** | Configurable rules — by MSISDN, regex, session, request type, nth-request |
| **Session store** | In-memory per-session balance tracking |
| **Concurrency** | Thread-per-client |
| **Dependencies** | None — Python 3.8+ stdlib only |

---

## Quick Start

```bash
# Clone
git clone https://github.com/your-org/diameter-server.git
cd diameter-server

# Run (default: 192.168.66.29:3868)
python3 diameter_server.py
```

## Requirements

- Python **3.8** or later
- No third-party packages required

---

## Supported Diameter Messages

### Capabilities-Exchange (CER / CEA)

Exchanged at connection setup.  The server responds with its identity, vendor ID, and supported application.

```
Client  ──CER──►  Server
Client  ◄──CEA──  Server   Result-Code: 2001 (DIAMETER_SUCCESS)
```

### Device-Watchdog (DWR / DWA)

Keepalive. The server replies immediately.

```
Client  ──DWR──►  Server
Client  ◄──DWA──  Server
```

### Disconnect-Peer (DPR / DPA)

Graceful disconnect. The server acknowledges and closes.

```
Client  ──DPR──►  Server
Client  ◄──DPA──  Server
```

### Credit-Control (CCR / CCA) — Application-Id 4

The core charging interface.

| CCR-Type | Value | Behaviour |
|---|---|---|
| `INITIAL_REQUEST` | 1 | Creates session, grants `CC-Time = 100 s` |
| `UPDATE_REQUEST`  | 2 | Deducts used units, re-grants 100 s; returns `CREDIT_LIMIT_REACHED (4012)` if balance = 0 |
| `TERMINATION_REQUEST` | 3 | Closes session, logs final balance |
