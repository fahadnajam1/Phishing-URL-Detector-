# PhishGuard AI — URL Security Scanner

Real-time phishing detection using CheckPhish AI + Google Safe Browsing + Heuristic Engine.

## Project Structure
```
phishing_detector/
├── app.py               ← Flask backend
├── requirements.txt     ← Dependencies
├── README.md
└── templates/
    └── index.html       ← Frontend UI
```

## Setup & Run

### Step 1 — Install dependencies
```bash
pip install -r requirements.txt
```

### Step 2 — Run the server
```bash
python app.py
```

### Step 3 — Open in browser
```
http://localhost:5000
```

## Detection Layers (in order)
1. **Whitelist DB** — 50+ trusted domains instantly recognized
2. **CheckPhish AI** — Bolster AI real-time URL scanner (3000+ brands)
3. **Google Safe Browsing** — Google's threat database
4. **Heuristic Engine** — URL structure analysis (IP check, brand spoofing, obfuscation, etc.)

## API Keys (already configured in app.py)
- CheckPhish: `fawmqgphhtwn...`
- Google Safe Browsing: `AIzaSyCsvUoh...`
