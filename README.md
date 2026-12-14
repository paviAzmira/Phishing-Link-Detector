# 🛡️ PhishGuard

A Python and Streamlit-based phishing URL analysis tool combining heuristic checks with external threat-intelligence sources.

## Features

- Heuristic URL analysis with a risk score and explainable indicators.
- Threat-intelligence lookups using PhishTank, OpenPhish, and URLhaus.
- SQLite scan history.
- CSV export of scan history.
- Streamlit dashboard.

## How detection works

PhishGuard combines URL characteristics with threat-intelligence lookups. A low score or a `NOT_FOUND` response does **not** prove that a URL is safe. Results can include false positives and false negatives.

URLhaus checks require an optional Auth-Key. PhishGuard can still run without it; the URLhaus result will be marked unavailable. PhishTank and OpenPhish checks do not use that key in this project.

## Requirements

- Python 3.10 or newer
- Internet connection for threat-intelligence lookups

## Setup

### 1. Clone the repository

```bash
git clone https://github.com/paviAzmira/Phishing-Link-Detector.git
cd Phishing-Link-Detector
```

### 2. Create and activate a virtual environment

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Linux / macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Configure the optional URLhaus key

Copy `.env.example` to `.env` and add your own URLhaus Auth-Key:

Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

Linux / macOS:

```bash
cp .env.example .env
```

Edit `.env` locally. Never commit or share the real `.env` file. The repository's `.gitignore` excludes it.

### 5. Run the application

```bash
python -m streamlit run app.py
```

## Run the threat-intelligence test

```bash
python test_threat_intel.py
```

The test selects a URL from the live OpenPhish feed for lookup. **Do not open that URL in a browser.** It is sent to the configured threat-intelligence checks only.

## Project structure

```text
Phishing-Link-Detector/
├── app.py
├── detector.py
├── threat_intel.py
├── history.py
├── test_threat_intel.py
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

The SQLite database (`phishguard.db`) is created locally when the application runs and is intentionally not included in the repository.

## Security and responsible use

- Analyze URLs without visiting or opening suspicious links.
- Do not commit API keys, credentials, local databases, virtual environments, or private scan history.
- Use this project for educational and defensive security purposes.
- A clean result is not a guarantee that a URL is safe.

## Author

Pavan Kalyan — [GitHub](https://github.com/paviAzmira)
