# Real-Time Intrusion Detection System (IDS) Architecture Overview

## 1. System Summary
The Real-time Intrusion Detection Web App is a network monitoring system designed to analyze live network traffic and detect malicious activity at the packet and flow levels. It captures data packets natively on Windows using a local loopback interface, reconstructs complete network flows over time, extracts 39 distinct statistical features, and feeds them into machine learning models (a Random Forest classifier and an Autoencoder) to determine if a flow is "Benign" or a specific type of attack (DoS, DDoS, Port Scan, Brute-force). The system provides a live dashboard (built on Flask) to visualize these classifications, confidence scores, and origin IP countries in real-time.

## 2. High-Level Architecture
The system consists of three main logical layers:

### A. Data Ingestion Layer (Scapy Sniffer)
- **Role:** Captures live TCP/UDP packets passing through the network interface using `scapy`'s `AsyncSniffer`.
- **Mechanism:** It operates continuously in the background on a separate thread, intercepting raw traffic without blocking the web application.

### B. Flow Reconstruction & Feature Engineering Layer (`Flow`, `PacketInfo`, `FlowFeature`)
- **Role:** Groups individual packets into complete "flows" (a conversation between a Source IP/Port and Destination IP/Port) and calculates complex statistics for each flow.
- **Mechanism:**
  1. A captured packet is parsed into a `PacketInfo` object, extracting flags, payload sizes, protocols, and timestamps.
  2. The packet is assigned to an existing `Flow` or creates a new one based on a unique ID (`SrcIP-DstIP-SrcPort-DstPort-Proto`).
  3. The `Flow` class tracks packets in both the "forward" and "backward" directions, calculating inter-arrival times (IAT), flag frequencies, packet size variances, and flow duration.
  4. The flow is "terminated" (and finalized) either when a FIN/RST packet is observed (meaning the connection ended) or when it times out (inactive for >600 seconds).

### C. Machine Learning & Presentation Layer (Flask `application.py` & UI)
- **Role:** Classifies the finalized 39-feature statistical vector and displays it to the user.
- **Mechanism:**
  - **Random Forest (Supervised):** Receives the 39 features, standardizes them if necessary, and classifies the flow into 8 classes (Benign, DoS, DDoS, Botnet, Web Attack, Probe, FTP-Patator, SSH-Patator). It outputs both predictions and confidence probabilities.
  - **Autoencoder (Unsupervised):** Acts as an anomaly detector. It attempts to reconstruct the input features; high reconstruction errors signal unknown anomalies. LIME (Local Interpretable Model-Agnostic Explanations) is used to explain *why* the model made a specific prediction.
  - **Flask/Socket.IO:** The backend immediately emits the result over WebSockets to the frontend.
  - **Dashboard:** A dynamic web UI receives the WebSocket emissions, updating statistics counters, charts, tables, and risk indicators in real-time.

## 3. Program Workflow & Control Flow

The end-to-end lifecycle of a single network communication is as follows:

```mermaid
graph TD
    subgraph "Data Generation"
        A[External/Local Traffic] --> B[Network Interface\nLoopback/NIC]
        AG["Anomaly Generator\n(tools/anomaly_traffic.py)"] --> B
    end

    subgraph "Capture & Pipeline"
        B -->|scapy.sniff| C["newPacket()\napplication.py:290"]
        C --> D{Existing Flow ID?}
        
        D -->|No| E["Create new Flow()"]
        D -->|Yes| F["Update existing Flow()"]
        
        E --> G
        F --> G{"Connection Closed?\n(FIN/RST flag or Timeout)"}
        
        G -->|No| H["Wait for more packets"]
        H -.-> C
        
        G -->|Yes| I["flow.terminated()"]
        I --> J["Extract 39 features"]
    end

    subgraph "Machine Learning Engine"
        J --> K["classify()\napplication.py:196"]
        K --> L["IP/Geo Lookup"]
        K --> M["Random Forest Predict"]
        M --> N["Calculate Risk & Confidence"]
    end

    subgraph "Presentation"
        K --> O["Log to output_logs.csv"]
        N --> P["SocketIO Emit 'newresult'"]
        P --> Q["Dashboard UI Updates"]
    end
```

## 4. Current State & Mitigation Summary

As established in the system walkthrough, the original machine learning model suffered from a **domain gap**. It was trained on CICIDS 2018 (long-running flows on Linux networks) and failed to recognize synthetic attacks generated on a Windows loopback interface, leading to 100% "Benign" classifications.

To solve this, the architecture has been augmented with a **Retraining Pipeline** (`retrain_model.py`):
1. **Echo Server:** An echo server on port `9999` keeps synthetic attack connections alive, ensuring they possess the rich statistical features (backward packets, IAT variances) required for classification.
2. **Generators:** It runs a benign traffic generator and all attack profiles directly on the local Windows loopback.
3. **Re-training:** It captures these flows natively, extracting the 39 features, and retrains the `RandomForestClassifier` with balanced class weights.
4. **Resolution:** This forces the model to learn the specific characteristics (like default Window sizes) of the *host environment*, bridging the domain gap and allowing proper attack classification locally.
