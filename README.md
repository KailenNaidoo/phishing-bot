# 🛡️ AI Phishing Detection Bot (Microsoft Teams)

An AI-powered phishing detection assistant that analyses messages in real time, scores risk levels, scans URLs, and provides clear explanations — built for Microsoft Teams.

## 🧱 Architecture

```mermaid
flowchart TD
    A[Microsoft Teams] -->|Message| B[Bot Service - Node.js]
    B -->|POST /api/analyse| C[Spring Boot API]
    C --> D[Risk Engine]
    C --> E[URL Scanner]
    C --> F[AI Explanation Layer]
    D --> G[Risk Score 0-100]
    E --> H[URL Scan Results]
    F --> I[Human-Friendly Explanation]
    G --> J[Response]
    H --> J
    I --> J
    J -->|Adaptive Card| B
    B -->|Rich Card| A
```

## ⚙️ Features

- **Phishing Detection** — Pattern-based analysis of urgency language, credential requests, and sender spoofing
- **URL Scanning** — Detects suspicious TLDs, IP-based URLs, lookalike domains (homoglyphs), URL shorteners, and excessive subdomains
- **Risk Scoring** — 0–100 score with levels: LOW, MEDIUM, HIGH, CRITICAL
- **AI Explanations** — Azure OpenAI integration for natural language risk explanations (with rule-based fallback)
- **Teams Integration** — Adaptive Cards with colour-coded results, indicators, and URL scan details

## 📸 Example API Response

```json
{
  "isPhishing": true,
  "riskScore": 75,
  "riskLevel": "CRITICAL",
  "explanation": "⚠️ This message has been flagged as potentially dangerous...",
  "indicators": [
    "Contains urgency language designed to pressure quick action",
    "Requests sensitive credentials or personal information",
    "Contains 1 suspicious URL(s)"
  ],
  "urlResults": [
    {
      "url": "http://fnb-secure-login.tk/verify",
      "isSuspicious": true,
      "reason": "Uses suspicious top-level domain: .tk"
    }
  ]
}
```

## 🛠️ Tech Stack

| Component | Technology |
|-----------|-----------|
| Backend API | Java 17, Spring Boot 3.3 |
| Bot Service | Node.js, Bot Framework SDK 4 |
| AI Layer | Azure OpenAI (GPT-4) |
| Chat Platform | Microsoft Teams |
| Cards | Adaptive Cards 1.4 |

## 📁 Project Structure

```
├── backend/                        # Spring Boot API
│   ├── pom.xml
│   └── src/main/java/com/phishingbot/
│       ├── controller/
│       │   ├── AnalyseController.java      # POST /api/analyse
│       │   └── HealthController.java       # GET /health
│       ├── dto/
│       │   ├── AnalyseRequest.java
│       │   └── AnalyseResponse.java
│       ├── service/
│       │   ├── PhishingDetectionService.java   # Orchestrator
│       │   ├── RiskEngine.java                 # Rule-based scoring
│       │   ├── AiExplanationService.java       # Azure OpenAI
│       │   └── UrlScannerService.java          # URL analysis
│       └── config/
│           └── CorsConfig.java
├── bot/                            # Teams Bot (Node.js)
│   ├── package.json
│   ├── appManifest/manifest.json   # Teams app manifest
│   └── src/
│       ├── index.js                # Server entry point
│       └── phishingBot.js          # Message handler + Adaptive Cards
└── README.md
```

## 🚀 Getting Started

### Prerequisites

- Java 17+
- Node.js 18+
- Maven 3.8+
- (Optional) Azure OpenAI API key for AI-powered explanations

### 1. Run the Backend

```bash
cd backend
mvn spring-boot:run
```

The API starts on `http://localhost:8080`.

### 2. Run the Bot

```bash
cd bot
cp .env.example .env
# Edit .env with your Bot Framework credentials
npm install
npm start
```

The bot listens on `http://localhost:3978/api/messages`.

### 3. Test the API Directly

```bash
curl -X POST http://localhost:8080/api/analyse \
  -H "Content-Type: application/json" \
  -d '{
    "message": "URGENT: Click http://micr0soft-verify.xyz/login to verify your account now!",
    "senderEmail": "support@random-domain.com",
    "senderName": "Microsoft Support"
  }'
```

### 4. Environment Variables

| Variable | Description | Required |
|----------|-------------|----------|
| `AZURE_OPENAI_ENDPOINT` | Azure OpenAI resource URL | No (fallback works without it) |
| `AZURE_OPENAI_KEY` | Azure OpenAI API key | No |
| `AZURE_OPENAI_DEPLOYMENT` | Model deployment name | No |
| `MICROSOFT_APP_ID` | Bot Framework app ID | For Teams deployment |
| `MICROSOFT_APP_PASSWORD` | Bot Framework password | For Teams deployment |

## 🔍 What the Risk Engine Detects

| Indicator | Score Impact |
|-----------|-------------|
| Urgency language ("act now", "immediately", "expire") | +25 |
| Credential requests (password, PIN, SSN) | +30 |
| Suspicious URLs (per URL) | +20 |
| Suspicious sender patterns | +15 |
| Sender name/email mismatch (brand spoofing) | +20 |

## 🔗 URL Scanner Checks

- Suspicious TLDs (`.xyz`, `.tk`, `.top`, `.click`, etc.)
- IP addresses instead of domain names
- Lookalike/homoglyph domains (`micr0soft`, `g00gle`, `paypa1`)
- URL shorteners (`bit.ly`, `tinyurl.com`, etc.)
- Excessive subdomains (obfuscation technique)

## 📈 Future Enhancements

- [ ] Threat intelligence feed integration (VirusTotal, PhishTank)
- [ ] Admin dashboard with analytics
- [ ] User feedback loop for model improvement
- [ ] SSO integration
- [ ] Message forwarding/quarantine actions
- [ ] Database for historical analysis

## 📄 License

MIT
