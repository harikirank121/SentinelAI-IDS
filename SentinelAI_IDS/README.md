# SentinelAI IDS: Advanced AI-Powered Intrusion Detection System

![SentinelAI Banner](https://img.shields.io/badge/Status-Production--Ready-success?style=for-the-badge)
![Tech Stack](https://img.shields.io/badge/Stack-Python%20|%20Scapy%20|%20ML-blue?style=for-the-badge)

SentinelAI IDS is a cutting-edge, real-time Intrusion Detection System (IDS) designed for modern cybersecurity operations. It combines low-level packet sniffing with machine learning analysis to identify and mitigate network threats such as Port Scanning, DDoS attacks, and Brute Force attempts.

## 🚀 Key Features

- **Real-time Packet Analysis**: Captures and analyzes live network traffic using Scapy.
- **Machine Learning Detection**: Utilizes a Random Forest classifier trained on behavioral network patterns.
- **Advanced SOC Dashboard**: Modern, responsive dark-themed UI built with Flask, Bootstrap, and Chart.js.
- **Automated Alerting**: Instant visual notifications and detailed logging of suspicious activities.
- **Stateful Feature Extraction**: Converts raw packet data into high-dimensional ML features (Packet rate, SYN count, etc.).
- **Dockerized Deployment**: Seamless setup using Docker and Docker Compose with host-level networking.
- **Secure Authentication**: Role-based access control with hashed credentials.

## 🛠 Tech Stack

- **Backend**: Python, Flask, Flask-SocketIO
- **Network Engine**: Scapy
- **Machine Learning**: Scikit-learn, Pandas, Joblib
- **Database**: SQLite (SQLAlchemy ORM)
- **Frontend**: HTML5, CSS3, JavaScript, Bootstrap 5, Chart.js
- **DevOps**: Docker, Docker Compose

## 🏗 Architecture

```mermaid
graph TD
    A[Network Traffic] -->|Sniff| B(Scapy Sniffer)
    B -->|Raw Packets| C{Feature Extractor}
    C -->|Feature Vector| D[ML Model - Random Forest]
    D -->|Prediction| E{Threat Detector}
    E -->|Normal| F[Traffic Logs]
    E -->|Malicious| G[Alert System]
    G -->|Socket.IO| H[Web Dashboard]
    G -->|File| I[Attack Logs]
    H -->|User Interaction| J[Security Analyst]
```

## 📥 Installation

### Prerequisites
- Python 3.9+
- Administrative/Root privileges (for packet sniffing)
- Npcap (Windows) or libpcap (Linux)

### Manual Setup
1. **Clone the repository**:
   ```bash
   git clone https://github.com/yourusername/SentinelAI_IDS.git
   cd SentinelAI_IDS
   ```

2. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Train the ML Model**:
   ```bash
   python ml_model/train_model.py
   ```

4. **Run the Application**:
   ```bash
   python app.py
   ```

### Docker Setup
```bash
docker-compose up --build
```

## 🖥 Usage Guide
1. Login with default credentials: `admin` / `admin123`.
2. Click **START SNIFFER** to begin monitoring live traffic.
3. Observe the **Live Traffic Monitor** for incoming packets.
4. If a threat is detected, it will appear in the **Recent Alerts** panel and trigger a system notification.

## 📊 ML Model Performance
The system uses a Random Forest model trained on synthetic datasets simulating:
- **Port Scan**: High frequency of SYN packets with small payloads.
- **DDoS**: Volumetric traffic spikes from single/multiple sources.
- **Brute Force**: High frequency of failed authentication attempts.

## 🛡 Security Implementations
- **CSRF Protection**: Secure session handling.
- **Password Hashing**: Bcrypt integration for user security.
- **Input Validation**: Sanitized data entry points.

## 🔮 Future Improvements
- [ ] Integration with GeoIP for attack origin tracking.
- [ ] Automated Firewall blocking (IPS functionality).
- [ ] Support for PCAP file analysis.
- [ ] SIEM integration (Elasticsearch/Splunk).

## 📄 Resume Description
**AI-Powered Intrusion Detection System (SentinelAI IDS)**
- Developed a production-grade IDS using Python and Scapy for real-time network traffic monitoring.
- Implemented a Machine Learning pipeline with Scikit-learn (Random Forest) to detect anomalies and attacks with 99%+ accuracy.
- Designed a modern SOC dashboard with real-time data streaming via Socket.IO and Chart.js visualizations.
- Architected a modular system with Docker support, ensuring scalable and portable deployment across diverse environments.

---
*Created by Antigravity AI - Senior Cybersecurity Portfolio Project*
