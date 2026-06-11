#  Static Vulnerability Analyser

A real-time, two-phase static code analysis tool that scans GitHub repositories for security vulnerabilities in PHP code. Combines instant regex-based detection with deep LLM-powered analysis using LangGraph + Ollama (Mistral).

## Features

- **Two-Phase Scanning** — Instant regex detection (secrets, SQLi, XSS, RCE, etc.) followed by AI-driven deep analysis
- **Real-Time WebSocket Streaming** — Results appear as they are found; no polling or page refresh
- **GitHub Repository Cloning** — Paste any public GitHub URL and scan immediately
- **Interactive File Tree** — Explore the repository structure in the browser
- **Dark/Light Mode** — Theme-aware UI (defaults to dark)
- **19 Regex Rules** — Covers credentials, API keys, SQL injection, XSS, command injection, LFI/RFI, insecure deserialization, and more
- **LLM-Powered Analysis** — LangGraph state graph with Mistral (via Ollama) for contextual vulnerability detection
- **Privacy-Preserving** — All inference runs locally; no data leaves your machine

## Tech Stack

### Frontend
| Technology | Purpose |
|------------|---------|
| Next.js 14 (App Router) | React framework |
| React 18 + TypeScript | UI & type safety |
| Tailwind CSS + shadcn/ui | Styling & component primitives |
| react-resizable-panels | Three-panel resizable layout |
| next-themes | Dark/light mode |

### Backend
| Technology | Purpose |
|------------|---------|
| Python 3.10+ | Runtime |
| websockets | WebSocket server (ws://localhost:8765) |
| GitPython | Clone GitHub repositories |
| LangGraph + LangChain | LLM orchestration graph |
| Ollama (Mistral) | Local LLM inference |

## Prerequisites

- **Node.js** 18+ and **npm**
- **Python** 3.10+
- **Ollama** installed and running ([ollama.ai](https://ollama.ai))
- **Mistral model** pulled via Ollama

## Installation

### 1. Clone the repository

```bash
git clone <repo-url>
cd updatedgGithubVuln
```

### 2. Start Ollama

```bash
ollama serve
```

Verify it is running:

```bash
curl http://localhost:11434
```

Pull the Mistral model (if not already present):

```bash
ollama pull mistral
```

### 3. Set up the backend

```bash
cd server
pip install -r requirements.txt
python websocket.py
```

The WebSocket server starts on `ws://localhost:8765`.

### 4. Set up the frontend

Open a new terminal:

```bash
cd client
npm install
npm run dev
```

The Next.js dev server starts on `http://localhost:3000`.

## Usage

1. Open `http://localhost:3000` in your browser
2. Paste a **public GitHub repository URL** into the input field (e.g., `https://github.com/animeshPi/sqlinjection-training-app.git`)
3. Click **Scan**
4. View results in real time:
   - **Left panel** — File explorer tree
   - **Center panel** — Scan progress + vulnerability findings
   - **Right panel** — Code viewer (coming soon)

Vulnerability cards show:
- Vulnerability type
- Source badge (`⚡ Instant` for regex, `🤖 AI` for deep scan)
- File path and affected line numbers
- Description and remediation guidance

## Project Structure

```
├── client/                        # Next.js frontend
│   ├── public/
│   │   └── logowithWhite.png      # XENO AI brand logo
│   └── src/
│       ├── app/
│       │   ├── layout.tsx         # Root layout (theme, metadata, toast)
│       │   ├── page.tsx           # Home page — renders <Resizable />
│       │   └── globals.css        # Tailwind + CSS custom properties
│       └── components/
│           ├── Resizable.tsx      # Main orchestrator (WebSocket, state, layout)
│           ├── TreeNode.tsx       # Recursive file tree component
│           ├── Select.tsx         # Model selector
│           ├── theme-provider.tsx # next-themes wrapper
│           └── ui/                # shadcn/ui primitives
├── server/                        # Python backend
│   ├── requirements.txt
│   └── websocket.py               # Single-file server (448 lines)
└── README.md
```

## Configuration

All configuration is currently hardcoded in `server/websocket.py`:

| Setting | Default | Location |
|---------|---------|----------|
| WebSocket host | `localhost` | `websocket.py:443` |
| WebSocket port | `8765` | `websocket.py:443` |
| Ollama model | `mistral` | `websocket.py:296` |
| LLM temperature | `0` | `websocket.py:299` |
| Thread pool workers | `4` | `websocket.py:321` |
| Analyzed file types | `.php` | `websocket.py:225` |

The frontend connects to `ws://localhost:8765` by default (`Resizable.tsx:71`).

## Scanning Rules

### Secrets & Credentials (10 patterns)
AWS Access/Secret Keys, Generic API Keys, Private Keys (PEM), GitHub/GitLab PATs, Bearer Tokens, Stripe Keys, Slack Tokens, Google API Keys, Hardcoded Passwords, Database Connection Strings

### Web Vulnerabilities (9 patterns)
SQL Injection (raw query + string concat), Cross-Site Scripting (XSS), Remote Code Execution (eval), Command Injection, File Inclusion (LFI/RFI), Insecure Deserialization, Weak Hashing (MD5/SHA1)

## WebSocket Protocol

**Client → Server:**
```json
{"url": "https://github.com/owner/repo.git"}
```

**Server → Client:**
- `{"file_structure": [...]}` — Repository file listing
- `{"file_length": 42}` — Count of PHP files found
- `{"status": "regex_scan_started" | "regex_scan_completed" | "ai_scan_started" | "ai_scan_completed" | "completed"}`
- `{"status": "file_done", "file": "path/file.php"}` — AI scan progress
- Vulnerability findings with `source`, `vulnerability_type`, `location`, `line_number`, `vulnerability_description`, `solution_description`
- `{"error": "..."}` — Error messages

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

Distributed under the MIT License. See `LICENSE` for more information.
