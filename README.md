<div align="center">

<img src="https://img.shields.io/badge/-NETWORK%20IDS-000000?style=for-the-badge&logo=shield&logoColor=00d4ff" alt="NIDS"/>

# 🛡️ Network Intrusion Detection System

### A real-time, Java-based NIDS with embedded database and live cyberpunk dashboard

<br/>

[![Java](https://img.shields.io/badge/Java-17%2B-ED8B00?style=for-the-badge&logo=openjdk&logoColor=white)](https://openjdk.org/)
[![Maven](https://img.shields.io/badge/Maven-3.8%2B-C71A36?style=for-the-badge&logo=apache-maven&logoColor=white)](https://maven.apache.org/)
[![SQLite](https://img.shields.io/badge/SQLite-Embedded-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Active-00ff88?style=for-the-badge)]()

<br/>

> **Zero external dependencies.** One JAR. One command. Full intrusion detection in seconds.

<br/>

```
╔══════════════════════════════════════════╗
║      Network Intrusion Detection System  ║
║              v1.0.0  -  NIDS             ║
╚══════════════════════════════════════════╝
[✓] Database initialized: ids_database.db
[✓] 15 detection rules seeded
[✓] Traffic monitor started (simulation mode)
[✓] NIDS is running! Dashboard: http://localhost:8080
```

</div>

---

## 📋 Table of Contents

- [Overview](#-overview)
- [Features](#-features)
- [Architecture](#-architecture)
- [Project Structure](#-project-structure)
- [Quick Start](#-quick-start)
- [Build & Run](#-build--run)
- [Dashboard](#-dashboard)
- [REST API Reference](#-rest-api-reference)
- [Database Schema](#-database-schema)
- [Detection Engine](#-detection-engine)
- [Threat Types](#-threat-types)
- [Auto-Block System](#-auto-block-system)
- [Production Deployment](#-production-deployment)
- [Tech Stack](#-tech-stack)
- [Contributing](#-contributing)

---

## 🔍 Overview

**NIDS** (Network Intrusion Detection System) is a fully self-contained Java application that monitors network traffic in real time, detects threats using a rule-based packet analysis engine, stores all events in an embedded SQLite database, and presents everything through a live cyberpunk-styled web dashboard.

It runs as a **single fat JAR** — no Spring Boot, no external database server, no Docker required. Just Java 17 and Maven.

---

## ✨ Features

| Category | Details |
|---|---|
| 🔬 **Detection** | 16 attack types detected via regex + heuristic rules |
| 🗄️ **Database** | Embedded SQLite — zero configuration, file-based persistence |
| 🌐 **Dashboard** | Real-time web UI served directly from the JAR |
| 🚫 **Auto-Block** | IPs auto-blacklisted after 3 CRITICAL alerts |
| 📡 **REST API** | 10 JSON endpoints for full alert & stats access |
| 🔌 **No Frameworks** | Built entirely on the Java standard library + SQLite JDBC |
| 📊 **Live Stats** | PPS counter, protocol distribution, threat score gauge |
| 📜 **Rules Engine** | 15 pre-seeded detection rules, all viewable in dashboard |
| 🌍 **Geo Stub** | Source IP country classification (pluggable) |
| 🔄 **Session Tracking** | Per-IP connection tracking for scan/brute-force detection |

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                         NIDS Application                        │
│                                                                 │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────────┐  │
│  │   Traffic    │───▶│   Packet     │───▶│  Alert Service   │  │
│  │   Monitor    │    │   Analyzer   │    │  (Auto-Block)    │  │
│  │  (Capture /  │    │  (16 Rules)  │    │                  │  │
│  │  Simulation) │    │              │    │                  │  │
│  └──────────────┘    └──────────────┘    └────────┬─────────┘  │
│                                                   │            │
│                                          ┌────────▼─────────┐  │
│  ┌──────────────────────────────────┐    │  Database Manager │  │
│  │        HTTP API Server           │◀──▶│  (SQLite JDBC)    │  │
│  │  GET /api/alerts                 │    │                  │  │
│  │  GET /api/stats                  │    │  ┌────────────┐  │  │
│  │  GET /api/live                   │    │  │ alerts     │  │  │
│  │  GET /api/rules                  │    │  │ rules      │  │  │
│  │  GET /api/blocked                │    │  │ blocked_ips│  │  │
│  │  GET /api/attackers              │    │  │ traffic_   │  │  │
│  │  POST /api/alerts/{id}/ack       │    │  │   stats    │  │  │
│  └──────────────┬───────────────────┘    │  └────────────┘  │  │
│                 │                        └──────────────────┘  │
│  ┌──────────────▼───────────────────┐                          │
│  │       dashboard.html             │                          │
│  │   Live Threat Feed  │  Gauge     │                          │
│  │   Alert Table       │  Charts    │                          │
│  │   Rules Viewer      │  Blocklist │                          │
│  └──────────────────────────────────┘                          │
└─────────────────────────────────────────────────────────────────┘
```

---

## 📁 Project Structure

```
NetworkIDS/
│
├── 📄 pom.xml                                  ← Maven build + shade plugin
├── 📄 README.md
│
└── src/
    └── main/
        ├── java/com/ids/
        │   │
        │   ├── 🚀 NetworkIDSApp.java            ← Main entry point
        │   │
        │   ├── model/
        │   │   ├── 📦 Alert.java               ← Alert entity (JSON serializable)
        │   │   └── 📦 NetworkPacket.java        ← Packet model (protocol, flags, TTL)
        │   │
        │   ├── database/
        │   │   └── 🗄️ DatabaseManager.java     ← SQLite CRUD, table creation, seeding
        │   │
        │   ├── detector/
        │   │   └── 🔬 PacketAnalyzer.java      ← Core threat detection engine
        │   │
        │   ├── service/
        │   │   ├── ⚙️ AlertService.java         ← Alert lifecycle + auto-block logic
        │   │   └── 📡 TrafficMonitor.java       ← Packet capture / simulation engine
        │   │
        │   └── api/
        │       └── 🌐 IDSHttpServer.java        ← Embedded HTTP server + REST routes
        │
        └── resources/
            └── 🖥️ dashboard.html               ← Full cyberpunk web dashboard
```

---

## ⚡ Quick Start

### Prerequisites

| Tool | Minimum Version | Check |
|------|----------------|-------|
| Java JDK | 17 | `java -version` |
| Apache Maven | 3.8 | `mvn -version` |

> **No other dependencies needed.** SQLite JDBC is bundled into the fat JAR by Maven Shade Plugin.

### One-liner

```bash
git clone https://github.com/your-username/NetworkIDS.git && cd NetworkIDS && mvn clean package -q && java -jar target/network-ids-1.0.0.jar
```

Then open **http://localhost:8080** in your browser.

---

## 🔨 Build & Run

### Step 1 — Clone

```bash
git clone https://github.com/your-username/NetworkIDS.git
cd NetworkIDS
```

### Step 2 — Build

```bash
mvn clean package
```

This produces a fat JAR at `target/network-ids-1.0.0.jar` (~8MB) that includes the SQLite JDBC driver.

```
[INFO] Building jar: target/network-ids-1.0.0.jar
[INFO] BUILD SUCCESS
```

### Step 3 — Run

```bash
java -jar target/network-ids-1.0.0.jar
```

Expected output:

```
╔══════════════════════════════════════════╗
║      Network Intrusion Detection System  ║
║              v1.0.0  -  NIDS             ║
╚══════════════════════════════════════════╝
[*] Initializing embedded database...
[✓] Database initialized: ids_database.db
[✓] Seeded 15 detection rules.
[*] Starting Alert Service...
[*] Starting Traffic Monitor...
[✓] Traffic monitor started (simulation mode)
[*] Starting HTTP API Server on port 8080...
[✓] NIDS is running! Dashboard: http://localhost:8080
[*] Press Ctrl+C to stop.
```

### Step 4 — Open Dashboard

```
http://localhost:8080
```

### Optional — Change Port

```bash
# Edit IDSHttpServer.java line: server.start(8080)
# Or pass as system property (if extended):
java -Dids.port=9090 -jar target/network-ids-1.0.0.jar
```

### Stopping

```
Ctrl + C
```

```
[*] Shutting down NIDS...
[✓] NIDS stopped.
```

---

## 🖥️ Dashboard

The dashboard is served at `http://localhost:8080` and auto-refreshes every 3 seconds.

### Tab 1 — Dashboard (Overview)

| Widget | Description |
|--------|-------------|
| 📊 **Stat Cards** | Live counts for Critical / High / Medium / Low alerts, total packets captured, active connections |
| 🎯 **Threat Gauge** | SVG arc meter showing overall threat score 0–100 with animated needle |
| 📡 **Live Threat Feed** | Real-time scrolling terminal log of incoming alerts |
| 🌍 **Top Attackers** | Top 10 source IPs by alert count with bar chart |
| 📈 **Attack Type Breakdown** | Frequency of each detected attack category |
| 🔌 **Protocol Distribution** | TCP / UDP / Suspicious packet ratios |

### Tab 2 — Alerts

- Full alert table with **ID, Timestamp, Type, Severity, Source IP, Destination, Risk Score, Category, Status**
- **Filter** by: Severity (Critical / High / Medium / Low), Status (Active / Acknowledged / Resolved), Row limit (50 / 100 / 200)
- **Actions**: `ACK` (acknowledge) and `✓` (resolve) buttons per row
- Risk score shown as colored progress bar

### Tab 3 — Threat Intel

- **Risk Matrix** — probability vs impact chart for each attack class
- **Vulnerability Surface** — open ports and services with exposure rating
- **Critical Events Log** — filterable table of CRITICAL-severity alerts with description

### Tab 4 — Detection Rules

- Lists all 15 pre-seeded detection rules
- Shows: Rule name, severity badge, hit count, pattern identifier
- Toggle switches (UI display, extensible to enable/disable via API)

### Tab 5 — Blocked IPs

- All IPs in the `blocked_ips` table
- Shows: IP address, `AUTO` badge if auto-blocked, reason, timestamp
- Counter badge in nav tab updates live

---

## 🌐 REST API Reference

Base URL: `http://localhost:8080`

All endpoints return `Content-Type: application/json` with CORS headers enabled.

### Alerts

| Method | Endpoint | Query Params | Description |
|--------|----------|-------------|-------------|
| `GET` | `/api/alerts` | `limit`, `severity`, `status` | List alerts |
| `POST` | `/api/alerts/{id}/acknowledge` | — | Set alert status to ACKNOWLEDGED |
| `POST` | `/api/alerts/{id}/resolve` | — | Set alert status to RESOLVED |

**Example — fetch top 10 critical active alerts:**
```bash
curl "http://localhost:8080/api/alerts?limit=10&severity=CRITICAL&status=ACTIVE"
```

**Response:**
```json
[
  {
    "id": 42,
    "type": "SQL_INJECT",
    "sourceIp": "185.220.101.45",
    "destIp": "192.168.1.1",
    "sourcePort": 54321,
    "destPort": 80,
    "protocol": "HTTP",
    "severity": "CRITICAL",
    "status": "ACTIVE",
    "description": "SQL injection pattern detected in HTTP payload",
    "payload": "GET /search?q=admin' UNION SELECT...",
    "riskScore": 92,
    "timestamp": "2025-04-27 14:23:11",
    "packetCount": 1,
    "countryCode": "RU",
    "attackCategory": "Web Attack"
  }
]
```

### Statistics & Live Data

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/stats` | Alert counts by severity + session total |
| `GET` | `/api/live` | Live packet counters: PPS, bytes, TCP/UDP, connections |
| `GET` | `/api/attackers` | Top 10 attacker IPs by alert count |
| `GET` | `/api/types` | Alert type frequency breakdown |

**Example — live stats:**
```bash
curl http://localhost:8080/api/live
```
```json
{
  "totalPackets": 184920,
  "totalBytes": 92460000,
  "tcpPackets": 120000,
  "udpPackets": 40000,
  "suspiciousPackets": 312,
  "pps": 847.0,
  "activeConnections": 34
}
```

### Rules & Blocklist

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/rules` | All detection rules with hit counts |
| `GET` | `/api/blocked` | All blocked IP addresses |

---

## 🗄️ Database Schema

The SQLite database file is created automatically as **`ids_database.db`** in the working directory on first run.

### Table: `alerts`

| Column | Type | Description |
|--------|------|-------------|
| `id` | INTEGER PK | Auto-incremented alert ID |
| `type` | TEXT | Attack type identifier (e.g. `SQL_INJECT`) |
| `source_ip` | TEXT | Attacker source IP |
| `dest_ip` | TEXT | Target destination IP |
| `source_port` | INTEGER | Source port |
| `dest_port` | INTEGER | Destination port |
| `protocol` | TEXT | Network protocol (TCP/UDP/HTTP/ICMP/ARP...) |
| `severity` | TEXT | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` |
| `status` | TEXT | `ACTIVE` / `ACKNOWLEDGED` / `RESOLVED` / `FALSE_POSITIVE` |
| `description` | TEXT | Human-readable alert description |
| `payload` | TEXT | Truncated packet payload snippet |
| `risk_score` | INTEGER | 0–100 risk score |
| `packet_count` | INTEGER | Number of packets in this event |
| `country_code` | TEXT | 2-letter geo-IP country code |
| `attack_category` | TEXT | Category (e.g. `Web Attack`, `Credential Attack`) |
| `timestamp` | TEXT | `YYYY-MM-DD HH:mm:ss` format |

### Table: `rules`

| Column | Type | Description |
|--------|------|-------------|
| `id` | INTEGER PK | Rule ID |
| `name` | TEXT | Human-readable rule name |
| `description` | TEXT | What the rule detects |
| `pattern` | TEXT | Rule pattern identifier |
| `severity` | TEXT | Default severity for matches |
| `enabled` | INTEGER | `1` = active, `0` = disabled |
| `hit_count` | INTEGER | Total times this rule has fired |
| `created_at` | TEXT | Rule creation timestamp |

### Table: `blocked_ips`

| Column | Type | Description |
|--------|------|-------------|
| `id` | INTEGER PK | Block entry ID |
| `ip_address` | TEXT UNIQUE | Blocked IP address |
| `reason` | TEXT | Why this IP was blocked |
| `blocked_at` | TEXT | When it was blocked |
| `expires_at` | TEXT | Optional expiry (nullable) |
| `auto_blocked` | INTEGER | `1` if auto-blocked by system, `0` if manual |

### Table: `traffic_stats`

| Column | Type | Description |
|--------|------|-------------|
| `id` | INTEGER PK | Entry ID |
| `bucket_time` | TEXT | Time bucket (per-minute granularity) |
| `total_packets` | INTEGER | Total packets in this window |
| `tcp_packets` | INTEGER | TCP packet count |
| `udp_packets` | INTEGER | UDP packet count |
| `http_requests` | INTEGER | HTTP request count |
| `suspicious_count` | INTEGER | Suspicious packet count |
| `bytes_in` | INTEGER | Inbound bytes |
| `bytes_out` | INTEGER | Outbound bytes |

---

## 🔬 Detection Engine

The `PacketAnalyzer` class implements stateful, multi-layered threat detection:

### 1. Signature-Based (Regex)

Payload content is matched against compiled `Pattern` objects:

```java
// SQL Injection
Pattern.compile("(?i)(union\\s+select|select\\s+\\*|drop\\s+table|...)")

// XSS
Pattern.compile("(?i)(<script[^>]*>|javascript:|onerror\\s*=|...)")

// Command Injection
Pattern.compile("(?i)(;\\s*(ls|cat|id|whoami|wget|curl|bash)\\b|...)")
```

### 2. Behavioral / Heuristic

| Behavior | Mechanism | Threshold |
|----------|-----------|-----------|
| Port Scan | Per-source `PortScanTracker` with distinct port set | 15 ports in session |
| DDoS Flood | Per-source packet rate counter | 1,000 packets |
| HTTP Brute Force | Login POST counter per source IP | 5 attempts |
| SSH Brute Force | Port-22 connection counter per IP | 4 connections |
| ICMP Flood | ICMP echo counter per IP | 200 packets |
| Data Exfiltration | Outbound packet size check | > 50,000 bytes to external |

### 3. Threat Intelligence

Known malicious IP prefixes are matched against source addresses:

```java
Set.of("185.220.", "193.32.", "45.142.", "91.108.", "198.54.")
```

### 4. Protocol Anomaly

- **ARP**: Unsolicited REPLY without prior request → ARP spoofing alert
- **TCP flags**: `SYN+FIN` combination → malformed packet / evasion scan
- **TTL**: Values < 1 or > 255 → invalid TTL anomaly
- **Backdoor ports**: Connections to ports 4444, 1337, 31337 → reverse shell alert

---

## ⚠️ Threat Types

| Type | Severity | Risk Score | Category | Detection Method |
|------|----------|------------|----------|-----------------|
| `PORT_SCAN` | 🟠 HIGH | 78 | Reconnaissance | 15+ distinct SYN ports per IP |
| `SQL_INJECT` | 🔴 CRITICAL | 92 | Web Attack | Regex on HTTP payload |
| `BRUTE_FORCE` | 🟠 HIGH | 80 | Credential Attack | 5+ POSTs to /login per IP |
| `DDOS_FLOOD` | 🔴 CRITICAL | 95 | DoS/DDoS | 1000+ packets per IP burst |
| `XSS_ATTACK` | 🟡 MEDIUM | 65 | Web Attack | Regex on HTTP payload |
| `PATH_TRAVERSAL` | 🟠 HIGH | 75 | Web Attack | `../` patterns in URI |
| `SSH_BRUTE` | 🟠 HIGH | 82 | Credential Attack | 4+ connections to port 22 |
| `CMD_INJECT` | 🔴 CRITICAL | 97 | Remote Code Execution | Shell metacharacter regex |
| `DATA_EXFIL` | 🔴 CRITICAL | 90 | Exfiltration | >50KB outbound to external |
| `ARP_SPOOF` | 🟠 HIGH | 72 | Man-in-the-Middle | Unsolicited ARP REPLY |
| `DNS_MALICIOUS` | 🟡 MEDIUM | 60 | Threat Intel | Query to `.onion`/`.ru`/`.cn` |
| `ICMP_FLOOD` | 🟡 MEDIUM | 55 | DoS | 200+ ICMP packets per IP |
| `MALFORMED_PKT` | 🟢 LOW–MED | 25–50 | Evasion | Invalid flags / TTL |
| `RANSOMWARE_C2` | 🔴 CRITICAL | 99 | Malware C2 | Regex payload + port match |
| `REVERSE_SHELL` | 🔴 CRITICAL | 98 | Malware | Port 4444/1337/31337 |
| `KNOWN_BAD_IP` | 🟠 HIGH | 85 | Threat Intel | IP prefix blocklist match |

---

## 🚫 Auto-Block System

When any source IP accumulates **3 or more CRITICAL-severity** alerts in a session, `AlertService` automatically adds it to the `blocked_ips` table:

```
[!] AUTO-BLOCKED IP: 185.220.101.45
```

The block entry includes:
- `reason`: `"Auto-blocked: N critical alerts"`
- `auto_blocked`: `1`
- `blocked_at`: current timestamp

Auto-blocked IPs appear in the **Blocked IPs** tab of the dashboard with an `AUTO` badge.

---

## 🏭 Production Deployment

The current `TrafficMonitor` uses a built-in traffic simulator. To monitor real network interfaces, replace it with one of the following:

### Option A — Pcap4J (Recommended)

Add to `pom.xml`:
```xml
<dependency>
  <groupId>org.pcap4j</groupId>
  <artifactId>pcap4j-core</artifactId>
  <version>1.8.2</version>
</dependency>
```

Replace simulation in `TrafficMonitor.start()`:
```java
PcapNetworkInterface nif = Pcaps.findAllDevs().get(0); // or select by name
PcapHandle handle = nif.openLive(65536, PromiscuousMode.PROMISCUOUS, 10);
handle.loop(-1, packet -> {
    NetworkPacket pkt = mapFromPcap4j(packet);
    processPacket(pkt);
});
```

Requires `libpcap` (Linux/macOS) or `WinPcap`/`Npcap` (Windows).

### Option B — Run with Raw Socket (Linux)

```bash
sudo java -jar target/network-ids-1.0.0.jar
```

### Option C — Port Mirror / Network TAP

Point a SPAN port or TAP device at the host running NIDS and capture from that interface with Pcap4J.

### Running as a Service (Linux systemd)

```ini
# /etc/systemd/system/nids.service
[Unit]
Description=Network IDS
After=network.target

[Service]
User=root
WorkingDirectory=/opt/nids
ExecStart=/usr/bin/java -jar /opt/nids/network-ids-1.0.0.jar
Restart=on-failure
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable nids
sudo systemctl start nids
sudo journalctl -u nids -f
```

---

## 🛠️ Tech Stack

<div align="center">

| Layer | Technology | Purpose |
|-------|-----------|---------|
| **Language** | [![Java](https://img.shields.io/badge/Java-17-ED8B00?logo=openjdk&logoColor=white)](https://openjdk.org/) | Core application |
| **Build** | [![Maven](https://img.shields.io/badge/Maven-3.8-C71A36?logo=apache-maven&logoColor=white)](https://maven.apache.org/) | Dependency management, fat JAR |
| **Database** | [![SQLite](https://img.shields.io/badge/SQLite-3.45-003B57?logo=sqlite&logoColor=white)](https://sqlite.org/) | Embedded persistence |
| **HTTP Server** | `com.sun.net.httpserver` | Built-in JDK HTTP, no framework |
| **JDBC Driver** | `org.xerial:sqlite-jdbc:3.45.1.0` | SQLite Java driver |
| **Frontend** | HTML5 + CSS3 + Vanilla JS | Dashboard served from classpath |
| **Fonts** | Google Fonts (Orbitron, Rajdhani, Share Tech Mono) | Dashboard typography |
| **Detection** | Java regex + stateful heuristics | Threat analysis engine |

</div>

---

## 📸 Dashboard Preview

```
┌─────────────────────────────────────────────────────────────────────┐
│ 🛡 N·I·D·S   ● MONITORING   847 pps   14:23:11                     │
├──────┬──────────┬─────────────┬──────────┬──────────────────────────┤
│ DASH │ ALERTS 5 │ THREAT INTEL│  RULES   │  BLOCKED IPs 3           │
├─────────────────────────────────────────────────────────────────────┤
│  CRITICAL  │  HIGH   │  MEDIUM  │  LOW   │  PACKETS  │  CONNS       │
│     4      │    8    │    12    │   6    │   184.9K  │   34         │
├─────────────────────┬───────────────────────────────────────────────┤
│  LIVE THREAT FEED   │           THREAT LEVEL                        │
│  14:23:09 [CRIT]    │                                               │
│  SQL_INJECT         │        ╭──────────╮                           │
│  185.220.101.45     │       ╱            ╲                          │
│  14:23:07 [HIGH]    │      │      82      │                         │
│  PORT_SCAN          │       ╲            ╱                          │
│  45.142.212.100     │        ╰────│─────╯                           │
│  14:23:05 [CRIT]    │         HIGH THREAT                           │
│  RANSOMWARE_C2      │                                               │
│  185.156.73.11      │                                               │
└─────────────────────┴───────────────────────────────────────────────┘
```

---

## 🤝 Contributing

Contributions are welcome! Here are good starting points:

1. **Real packet capture** — integrate Pcap4J for live traffic
2. **More detection rules** — add SNORT-style rule import
3. **Email/Slack alerts** — notify on CRITICAL events
4. **GeoIP integration** — use MaxMind GeoLite2 for real country lookup
5. **Rate limiting** — add threshold configuration via properties file
6. **PCAP export** — export suspicious traffic as `.pcap` files
7. **REST auth** — add API key authentication to endpoints

```bash
# Fork → branch → commit → PR
git checkout -b feature/your-feature
git commit -m "feat: add your feature"
git push origin feature/your-feature
```

---

## 📄 License

```
MIT License — Copyright (c) 2025

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software to deal in the Software without restriction.
```

---

<div align="center">

**Built with ❤️ in Java — No frameworks. No nonsense. Just detection.**

[![Java](https://img.shields.io/badge/Java-ED8B00?style=flat-square&logo=openjdk&logoColor=white)](https://openjdk.org/)
[![SQLite](https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white)](https://sqlite.org/)
[![Maven](https://img.shields.io/badge/Maven-C71A36?style=flat-square&logo=apache-maven&logoColor=white)](https://maven.apache.org/)

</div>