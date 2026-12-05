# AI Log Analyzer

A lightweight, local log analysis dashboard built with Python and Streamlit. It helps developers and IT support engineers inspect Windows, Linux, and application logs.

## Features

- Upload multiple `.log`, `.txt`, `.out`, and `.err` files.
- Classify log lines into ERROR, WARNING, INFO, DEBUG, and UNKNOWN.
- Detect common issue patterns: network connectivity, timeouts, authentication/permissions, disk/storage, services/processes, databases, and memory.
- View severity and issue-category charts.
- Filter by severity, issue category, and text search.
- Export filtered entries to CSV.
- Includes a sample application log.

## Requirements

- Python 3.9 or newer
- pip

## Run locally

```bash
# 1. Clone the repository
git clone https://github.com/YOUR-USERNAME/ai-log-analyzer.git
cd ai-log-analyzer

# 2. (Optional but recommended) create a virtual environment
python -m venv .venv

# Windows PowerShell:
.venv\Scripts\Activate.ps1

# macOS / Linux:
source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Start the application
streamlit run app.py
```

Streamlit will print a local URL, usually http://localhost:8501. Open it in your browser.

## Quick test

The dashboard loads `samples/sample_application.log` by default when no files are uploaded. You can also upload your own logs.

## Project structure

```text
ai-log-analyzer/
├── app.py
├── requirements.txt
├── README.md
├── LICENSE
├── .gitignore
└── samples/
    └── sample_application.log
```

## Limitations

- This first release uses transparent regular-expression rules, not a generative AI model.
- Log formats vary. Timestamp extraction supports common ISO-style and `DD/MM/YYYY` timestamps; unrecognised formats remain blank.
- Severity and issue classification are heuristic and may need tuning for your environment.
- The application does not upload logs to an external service. Avoid uploading sensitive production logs to any hosted demo unless you have approval and have removed secrets and personal data.

## Roadmap

- [ ] Add configurable parsing rules and custom severity mappings.
- [ ] Add support for multiline stack traces.
- [ ] Add timeline and incident correlation views.
- [ ] Add optional Claude API-powered summaries with explicit user consent.
- [ ] Add automated tests and CI workflow.
- [ ] Add Docker deployment support.

## Contributing

Issues and pull requests are welcome. Please include a sanitized sample log when reporting parsing problems.

## License

MIT. See [LICENSE](LICENSE).
