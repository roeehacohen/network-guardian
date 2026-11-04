# Network Guardian: AI-Driven NDR Study Guide

## 🎯 Purpose of this Guide
This document frames the **Network Guardian** project not just as a network monitor, but as a sophisticated **AI-operable security subsystem**. It is designed to help you articulate the architectural depth of the project during interviews, focusing on three core pillars:
1. **AI Orchestration**
2. **Skill Architecture**
3. **Autonomous Response**

---

## 🚀 The Elevator Pitch
> "Network Guardian is a local network security subsystem that combines hybrid device discovery, behavioral monitoring, and endpoint investigation into an approval-gated workflow, exposed through an OpenClaw-ready orchestration layer."

**In simpler terms:** It's a home/office security engine that identifies who is connected, detects threats, and allows an AI agent (OpenClaw) to manage the network safely and autonomously.

---

## 🏗️ High-Level Architecture
The project is built on four distinct layers to ensure modularity and AI compatibility:

1.  **Collection Layer:** Gathers data from Router APIs, Active Scanning, Passive Sniffing, and Endpoint Agents.
2.  **Normalization Layer:** Merges disparate sources into a "Canonical Inventory" (Single Source of Truth).
3.  **Operation Layer:** Reasons about risks, generates events, and manages the job lifecycle.
4.  **Interface Layer:** Provides a stable API for OpenClaw and the Web/Desktop UIs.

---

## 🧠 Key Interview Pillars

### 1. AI Orchestration
**The Concept:** Moving beyond simple "log reading" to providing a stable operational interface for AI agents.

*   **Implementation:**
    *   `openclaw_adapter.py`: Acts as the stable Contract/API for the AI.
    *   `openclaw_operator.py`: The "Operational Brain" that handles deduplication, recommendations, and the hourly logic loop.
*   **Why it matters:** It prevents the AI from being coupled to internal implementation details.
*   **Interview Gold:**
    > "I designed the system around a stable **Orchestration Contract**. Instead of having the AI scrape raw files, it interacts with a high-level adapter that exposes inventory, events, and approval-gated actions."

### 2. Skill Architecture
**The Concept:** Designing a "Skill" that is platform-agnostic and independently testable.

*   **Implementation:** Clear separation between:
    *   **Business Logic:** (`core/action_manager.py`, `unified_inventory.py`) – How security works.
    *   **AI Interface:** (`SKILL.md`, `openclaw_adapter.py`) – How the AI understands and uses the system.
    *   **Presentation:** (`gui/web.py`, `index.html`) – How the user sees the data.
*   **Why it matters:** Enables replaceability and prevents "Spaghetti Code" where UI or AI logic leaks into security kernels.
*   **Interview Gold:**
    > "I implemented a **Strict Layered Architecture**. By decoupling the security core from the AI adapter and the UI, I ensured the system is modular, reusable, and independently testable."

### 3. Autonomous Response
**The Concept:** Proactive security that balances automation with human (or AI) oversight.

*   **Implementation:**
    *   **Fully Autonomous:** Discovery, inventory refreshes, and health checks.
    *   **Approval-Gated:** Disruptive actions like endpoint scans or remediation jobs.
    *   **Workflow:** `Create Job` → `Pending Approval` → `External Approval (AI/User)` → `Secure Execution`.
*   **Why it matters:** It makes the system proactive but not reckless.
*   **Interview Gold:**
    > "I designed a **Semi-Autonomous Response Model**. The system automatically correlates signals and recommends actions, but any disruptive state-change must pass through an **Approval Gate** before execution."

---

## 🛠️ Advanced Technical Deep-Dives

### 🛡️ Hybrid Device Discovery
*   **Problem:** Passive sniffing misses quiet devices; Router APIs lack behavioral data.
*   **Solution:** Merged data from 4 sources in `unified_inventory.py`.
*   **Key Decision:** Separated **Inventory Truth** (who is there) from **Behavioral Evidence** (what are they doing).

### 📡 Event Pipeline & Deduplication
*   **Problem:** Network monitoring is noisy.
*   **Solution:** Built a pipeline in `openclaw_operator.py` that handles cooldowns, severity scoring, and smart recommendations.

### 🧪 Endpoint Agent Flow
*   **Architecture:** Distributed workflow.
    1. Controller creates a persistent Job (SQLModel/SQLite).
    2. AI/User approves the Job.
    3. Controller communicates with Remote Agent via **JWT-Secured HTTP**.
    4. Agent executes locally and reports results.

---

## 💬 Interview Q&A (Short & Sharp)

**Q: Why use an Adapter Layer for the AI?**
**A:** Because the AI needs a stable **Operational Contract**. If the AI depends on internal modules, every refactor breaks the AI's ability to function.

**Q: How do you handle conflicting data from different sources?**
**A:** I use a **Confidence-Weighted Merge** model. Router data is authoritative for "presence," while packet analysis is authoritative for "behavior."

**Q: How did you make the system "Production-Ready"?**
**A:** I migrated the data layer to **SQLModel/SQLite**, implemented **JWT Authentication** for agents, and added **Structured JSON Logging** for better observability.

---

## 🔍 Technical Concepts Explained (Simple & Deep)

### 🛡️ Attack Detection: What, How, and Why?

*   **ARP Spoofing:**
    *   **What:** An attack where a hacker sends fake ARP messages to link their MAC address with the IP of a legitimate server/router.
    *   **How:** We monitor the ARP table for unexpected changes or multiple MACs claiming the same IP.
    *   **Why:** To prevent **Man-in-the-Middle (MITM)** attacks where traffic is intercepted.
*   **Port Scanning:**
    *   **What:** Probing a server or host for open ports to see what services are running.
    *   **How:** We flag internal IPs that attempt to connect to many different ports in a very short time.
    *   **Why:** It is usually the first step of an attack (**Reconnaissance**).
*   **Suspicious DNS:**
    *   **What:** Queries to domains that look "random" (DGA) or are on known blacklists.
    *   **How:** We analyze DNS packets using Scapy and compare them against threat intelligence feeds.
    *   **Why:** Malware uses these domains to talk to its **Command & Control (C2)** server.
*   **Beaconing:**
    *   **What:** A device sending small "heartbeat" signals to a server at regular intervals.
    *   **How:** We analyze traffic timing patterns to find repetitive, machine-like consistency.
    *   **Why:** This indicates a persistent infection or a "backdoor" waiting for instructions.
*   **Traffic Anomaly:**
    *   **What:** A device suddenly behaving differently (e.g., a printer uploading 5GB of data to Russia).
    *   **How:** We build a baseline of "normal" behavior and flag spikes in volume or weird GeoIP locations.
    *   **Why:** To catch **Data Exfiltration** (theft) or unauthorized remote access.

### 🌐 Scanning & Discovery: How do we find devices?

*   **Passive Sniffing (Scapy):**
    *   **How:** We "listen" to packets floating in the air/wire without sending anything.
    *   **Why:** It's invisible and non-disruptive, allowing us to see device behavior in real-time.
*   **ARP/NDP Scanning (Active):**
    *   **How:** We broadcast "Who has this IP?" (ARP for IPv4, NDP for IPv6) to the whole network.
    *   **Why:** To find **silent devices** that are connected but not currently talking.
*   **Service Discovery / Banner Grabbing:**
    *   **How:** We connect to an open port (like 80 for HTTP) and read the "Welcome" message (the banner).
    *   **Why:** To identify exactly what software is running (e.g., "Apache 2.4.1") so we can check for vulnerabilities.
*   **Router API Integration:**
    *   **How:** We ask the Router directly: "Give me your list of connected clients."
    *   **Why:** The Router is the **Source of Truth**; it knows about devices even if they are behind a firewall.

### 📚 Databases & Enrichment

*   **GeoIP (MaxMind):**
    *   **What:** A database that maps an IP address to a physical location (City, Country).
    *   **How:** We look up the destination IP of every outgoing connection.
    *   **Why:** To alert if a local device connects to a high-risk country where it has no business being.
*   **NVD (National Vulnerability Database):**
    *   **What:** The US government repository of all known software vulnerabilities (**CVEs**).
    *   **How:** We send the software version we found (from Banner Grabbing) to the NVD API.
    *   **Why:** To turn a list of "open ports" into a list of **actionable security risks**.

---

## 🛠️ The Tech Stack: Why These Tools?

| Tool | Usage | Rationale (The "Why") |
| :--- | :--- | :--- |
| **Python (3.11+)** | Core Language | Best libraries for networking and easy integration with AI agents. |
| **Scapy** | Packet Capture | Allows us to manipulate **Raw Packets** at a level standard libraries can't reach. |
| **SQLModel** | Database | Ensures our data is **validated (Pydantic)** and **persistent (SQLAlchemy)**. |
| **JWT (PyJWT)** | Auth | Standard way to secure communication so only **authorized controllers** can talk to agents. |
| **Flask** | Web API | Lightweight and fast for building the internal dashboard and agent APIs. |
| **Waitress** | Server | A **Production-ready** server that handles multiple users better than the default Flask server. |
| **Selenium** | Automation | Used to "scrape" data from routers that don't have a modern API. |

---

## 🏁 Conclusion for the Interviewer
> "The real value of this project isn't just network monitoring—it's the **Orchestration Framework**. I built a system that treats an AI agent as a first-class operator, managing complex security workflows through a safe, production-grade, and policy-driven architecture."
