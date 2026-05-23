import asyncio
import websockets
import os
import shutil
import git
import re
import json
import concurrent.futures

# --- LangChain / LangGraph ---
from langchain_ollama import OllamaLLM
from langchain_core.messages import HumanMessage
from langchain_core.callbacks import StreamingStdOutCallbackHandler
from langchain_core.callbacks.manager import CallbackManager
from langgraph.graph import END, StateGraph
from typing import TypedDict, Annotated
import operator


# ===========================================================================
# LangGraph state
# ===========================================================================

class AgentState(TypedDict):
    messages: Annotated[list, operator.add]


# ===========================================================================
# Regex-based instant scanner
# Each rule: (vulnerability_type, compiled_pattern, solution_description)
# ===========================================================================

REGEX_RULES: list[tuple[str, re.Pattern, str]] = [

    # ── API keys / secrets ──────────────────────────────────────────────────
    (
        "AWS Access Key Leak",
        re.compile(r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])"),
        "Remove the AWS Access Key ID from source code. Use environment variables "
        "or AWS IAM roles instead. Rotate the exposed key immediately in the AWS console.",
    ),
    (
        "AWS Secret Key Leak",
        re.compile(r"(?i)aws.{0,20}secret.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]"),
        "Remove the AWS Secret Access Key from source code. Store secrets in "
        "environment variables or a secrets manager (e.g. AWS Secrets Manager).",
    ),
    (
        "Generic API Key Leak",
        re.compile(
            r"(?i)(api[_\-]?key|apikey|api[_\-]?secret|access[_\-]?token|auth[_\-]?token)"
            r"\s*[=:]\s*['\"][a-zA-Z0-9\-_]{16,}['\"]"
        ),
        "Never hard-code API keys in source code. Load them from environment "
        "variables (os.getenv / $_ENV) or a vault service.",
    ),
    (
        "Private Key / Certificate Material",
        re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        "Private keys must never be committed to a repository. Revoke and regenerate "
        "the key immediately, then load it from a secure secrets store at runtime.",
    ),
    (
        "GitHub / GitLab Personal Access Token",
        re.compile(r"(?i)(gh[pousr]_[a-zA-Z0-9]{36,}|glpat-[a-zA-Z0-9\-_]{20,})"),
        "Revoke the token immediately on the provider's website and regenerate it. "
        "Use environment variables to inject tokens at runtime.",
    ),
    (
        "Generic Bearer / OAuth Token",
        re.compile(
            r"(?i)(bearer|oauth|token)[_\s]*[=:]\s*['\"][a-zA-Z0-9\-_.]{20,}['\"]"
        ),
        "Do not store bearer or OAuth tokens in source code. Fetch them at runtime "
        "using a secrets manager or environment variables.",
    ),
    (
        "Stripe Secret Key Leak",
        re.compile(r"sk_(live|test)_[a-zA-Z0-9]{24,}"),
        "Rotate the Stripe secret key immediately in the Stripe dashboard. "
        "Load it from an environment variable, never embed in code.",
    ),
    (
        "Slack Token Leak",
        re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
        "Revoke the Slack token at api.slack.com/apps and regenerate. "
        "Inject via environment variable.",
    ),
    (
        "Google API Key Leak",
        re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
        "Revoke the key in the Google Cloud Console and restrict API key usage "
        "by HTTP referrer or IP. Load from environment variables.",
    ),
    (
        "Hardcoded Password",
        re.compile(
            r"(?i)(password|passwd|pwd)\s*[=:]\s*['\"][^'\"]{4,}['\"]"
        ),
        "Never hard-code passwords. Use environment variables or a secrets manager "
        "and enforce strong password policies.",
    ),
    (
        "Database Connection String with Credentials",
        re.compile(
            r"(?i)(mysql|pgsql|postgresql|mongodb|mssql|sqlsrv|jdbc)"
            r".*:\/\/[^:]+:[^@]+@"
        ),
        "Remove credentials from connection strings in source code. Use environment "
        "variables or a secrets manager to supply database credentials at runtime.",
    ),

    # ── PHP-specific dangerous patterns ─────────────────────────────────────
    (
        "SQL Injection (Raw Query)",
        re.compile(
            r"(?i)(mysql_query|mysqli_query|pg_query|sqlite_query|mssql_query)\s*\("
            r"[^)]*\$_(GET|POST|REQUEST|COOKIE|SERVER)"
        ),
        "Use prepared statements with parameterised queries (PDO / mysqli). "
        "Never concatenate user-supplied input into SQL strings.",
    ),
    (
        "SQL Injection (String Concatenation)",
        re.compile(
            r"(?i)(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE).{0,80}"
            r"(\$_(GET|POST|REQUEST|COOKIE)|\\$\w+\s*\.\s*)"
        ),
        "Replace string-concatenated queries with PDO prepared statements and "
        "bound parameters to prevent SQL injection.",
    ),
    (
        "Cross-Site Scripting (XSS) – Unescaped Echo",
        re.compile(
            r"(?i)echo\s+.*\$_(GET|POST|REQUEST|COOKIE|SERVER)"
        ),
        "Wrap all user input in htmlspecialchars() with ENT_QUOTES before echoing: "
        "echo htmlspecialchars($_GET['x'], ENT_QUOTES, 'UTF-8');",
    ),
    (
        "Remote Code Execution – eval() with User Input",
        re.compile(
            r"(?i)eval\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)"
        ),
        "Never pass user input to eval(). Refactor the logic to avoid dynamic "
        "code execution entirely.",
    ),
    (
        "Command Injection",
        re.compile(
            r"(?i)(system|exec|shell_exec|passthru|popen|proc_open)\s*\("
            r"[^)]*\$_(GET|POST|REQUEST|COOKIE)"
        ),
        "Avoid passing user input to shell commands. If unavoidable, use "
        "escapeshellarg() / escapeshellcmd() and validate input strictly.",
    ),
    (
        "File Inclusion with User Input (LFI/RFI)",
        re.compile(
            r"(?i)(include|require|include_once|require_once)\s*\("
            r"[^)]*\$_(GET|POST|REQUEST|COOKIE)"
        ),
        "Never use user input to determine which file to include. Use a whitelist "
        "of allowed files and map user input to those values.",
    ),
    (
        "Insecure Deserialization",
        re.compile(
            r"(?i)unserialize\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)"
        ),
        "Do not deserialize untrusted data. Prefer JSON (json_decode) and validate "
        "the structure. If unserialize is necessary, use allowed_classes.",
    ),
    (
        "Weak Hashing Algorithm (MD5/SHA1 for Passwords)",
        re.compile(r"(?i)(md5|sha1)\s*\([^)]*\$(password|passwd|pwd|pass)\b"),
        "Use password_hash() with PASSWORD_BCRYPT or PASSWORD_ARGON2ID and verify "
        "with password_verify(). MD5 and SHA1 are cryptographically broken.",
    ),
]


def regex_scan_file(rel_path: str, content: str) -> list[dict]:
    """
    Run all regex rules against file content line-by-line.
    Returns a list of finding dicts (same shape as AI findings, source='regex').
    """
    lines = content.splitlines()
    findings: list[dict] = []

    for vuln_type, pattern, solution in REGEX_RULES:
        matched_lines: list[int] = []
        matched_snippets: list[str] = []

        for lineno, line in enumerate(lines, start=1):
            if pattern.search(line):
                matched_lines.append(lineno)
                # Truncate long lines for the snippet
                snippet = line.strip()[:120]
                matched_snippets.append(f"L{lineno}: {snippet}")

        if matched_lines:
            findings.append({
                "source": "regex",
                "vulnerability_type": vuln_type,
                "any_vulnerability_found": "true",
                "location": rel_path,
                "line_number": ", ".join(str(n) for n in matched_lines),
                "matched_snippets": matched_snippets,
                "vulnerability_description": (
                    f"Pattern match for '{vuln_type}' found on "
                    f"line(s) {', '.join(str(n) for n in matched_lines)} "
                    f"in {rel_path}."
                ),
                "solution_description": solution,
            })

    return findings  # empty list if nothing found — caller sends nothing


# ===========================================================================
# File helpers
# ===========================================================================

IMPORTANT_EXTENSIONS = [".php"]

def filter_important_files(file_paths: list[str]) -> list[str]:
    return [p for p in file_paths if any(p.endswith(ext) for ext in IMPORTANT_EXTENSIONS)]

def clone_repo(repo_url: str, clone_dir: str) -> str:
    os.makedirs(clone_dir, exist_ok=True)
    repo = git.Repo.clone_from(repo_url, clone_dir)
    return repo.working_tree_dir

def list_files(directory: str) -> list[str]:
    file_list = []
    for root, _dirs, files in os.walk(directory):
        for file in files:
            if file.startswith("."):
                continue
            abs_path = os.path.join(root, file)
            file_list.append(os.path.relpath(abs_path, directory))
    return file_list

def read_file(file_path: str) -> str | None:
    try:
        with open(file_path, "r", errors="replace") as fh:
            return fh.read()
    except FileNotFoundError:
        print(f"[WARN] File not found: {file_path}")
        return None


# ===========================================================================
# Prompt / summariser template
# ===========================================================================

SUMMARIZER = """
Task: Analyzing GitHub Repository Files for Web Vulnerabilities

Description: Your task is to meticulously analyze GitHub repository files for
potential web vulnerabilities that could compromise security. Specifically, focus
on identifying vulnerabilities such as SQL injection (SQLi), cross-site scripting
(XSS), and other common web attack vectors. Pinpoint any code segments or patterns
that pose a risk to software security.

Output Format:
For each identified web vulnerability, provide the following details:

Vulnerability Type: Specify the type of vulnerability found (e.g., SQL injection, XSS).
Location: Full file path and line numbers where the vulnerability is present.
Line Number: Only include the line numbers where the vulnerability exists.
Solution: Provide a solution to mitigate the vulnerability including the full solution.

Output only JSON for text and markup for code. The code should be in markup format.
No extra text — just the JSON object below. Always include "source": "ai":

{
    "source": "ai",
    "vulnerability_type": "vulnerability_type",
    "any_vulnerability_found": "true/false",
    "location": "full_file_path",
    "line_number": "line_number",
    "vulnerability_description": "vulnerability_description",
    "solution_description": "solution_description"
}
"""


# ===========================================================================
# Build the LangGraph runnable
# ===========================================================================

def build_runnable():
    model = OllamaLLM(
        model="mistral",
        callbacks=CallbackManager([StreamingStdOutCallbackHandler()]),
        verbose=False,
        temperature=0,
    )

    def call_model(state: AgentState) -> AgentState:
        prompt = "\n".join(
            m.content if hasattr(m, "content") else str(m)
            for m in state["messages"]
        )
        response = model.invoke(prompt)
        return {"messages": [HumanMessage(content=response)]}

    graph = StateGraph(AgentState)
    graph.add_node("oracle", call_model)
    graph.add_edge("oracle", END)
    graph.set_entry_point("oracle")
    return graph.compile()


RUNNABLE = build_runnable()
BASE_DIR = os.path.abspath(os.getcwd())

# Thread-pool for running blocking LLM calls without stalling the event loop
AI_EXECUTOR = concurrent.futures.ThreadPoolExecutor(max_workers=4)


# ===========================================================================
# WebSocket handler
# ===========================================================================

async def handler(websocket):
    async for message in websocket:
        try:
            json_message = json.loads(message)
        except json.JSONDecodeError:
            await websocket.send(json.dumps({"error": "Invalid JSON received."}))
            continue

        github_url = json_message.get("url")
        if not github_url:
            await websocket.send(json.dumps({"error": "Missing 'url' field."}))
            continue

        print(f"[INFO] Received URL: {github_url}")

        match = re.search(r"/([^/]+?)(?:\.git)?/?$", github_url)
        if not match:
            await websocket.send(json.dumps({"error": "Could not parse repo name from URL."}))
            continue

        clone_file_name = match.group(1)
        clone_dir = os.path.join(BASE_DIR, clone_file_name)

        # Always delete stale clone so we get a fresh copy
        if os.path.exists(clone_dir):
            shutil.rmtree(clone_dir)
            print(f"[INFO] Deleted existing directory: {clone_dir}")

        try:
            repo_path = clone_repo(github_url, clone_dir)
        except git.exc.GitCommandError as exc:
            await websocket.send(json.dumps({"error": f"Git clone failed: {exc}"}))
            continue

        all_files = list_files(repo_path)
        php_files = filter_important_files(all_files)

        await websocket.send(json.dumps({"file_structure": all_files}))
        await websocket.send(json.dumps({"file_length": len(php_files)}))

        if not php_files:
            await websocket.send(json.dumps({
                "error": "The provided GitHub Repo doesn't contain any .php file."
            }))
            continue

        # ── Phase 1: instant regex scan (synchronous, no AI needed) ─────────
        await websocket.send(json.dumps({"status": "regex_scan_started"}))

        file_contents: dict[str, str] = {}   # cache for Phase 2

        for rel_path in php_files:
            file_path = os.path.join(clone_dir, rel_path)
            content = read_file(file_path)
            if content is None:
                continue

            file_contents[rel_path] = content   # cache for AI phase

            findings = regex_scan_file(rel_path, content)
            for finding in findings:
                await websocket.send(json.dumps(finding))
                print(f"[REGEX] {rel_path} → {finding['vulnerability_type']}")

        await websocket.send(json.dumps({"status": "regex_scan_completed"}))

        # ── Phase 2: AI deep-scan (async, non-blocking via thread-pool) ─────
        await websocket.send(json.dumps({"status": "ai_scan_started"}))

        loop = asyncio.get_running_loop()

        async def ai_scan_file(rel_path: str, content: str) -> None:
            """Run LLM in a thread so the event loop stays responsive."""
            prompt = content + f"\nfile_name:{rel_path}\n" + SUMMARIZER
            print(f"[AI] Scanning: {rel_path}")
            try:
                result = await loop.run_in_executor(
                    AI_EXECUTOR,
                    lambda: RUNNABLE.invoke({"messages": [HumanMessage(content=prompt)]})
                )
                last_msg = result["messages"][-1]
                output = last_msg.content if hasattr(last_msg, "content") else str(last_msg)
                await websocket.send(output)
                print(f"[AI] Done: {rel_path}")
            except Exception as exc:
                err = {
                    "source": "ai",
                    "error": f"AI scan failed for {rel_path}: {exc}",
                    "location": rel_path,
                }
                await websocket.send(json.dumps(err))
                print(f"[AI][ERROR] {rel_path}: {exc}")
            finally:
                # Always fires — tells the client one more file is fully done
                await websocket.send(json.dumps({"status": "file_done", "file": rel_path}))

        # Run all AI scans concurrently
        ai_tasks = [
            ai_scan_file(rel_path, content)
            for rel_path, content in file_contents.items()
        ]
        await asyncio.gather(*ai_tasks)

        await websocket.send(json.dumps({"status": "ai_scan_completed"}))
        await websocket.send(json.dumps({"status": "completed"}))

        if json_message.get("llm"):
            print("[INFO] llm flag set — reserved for future use.")


# ===========================================================================
# Entry point
# ===========================================================================

async def main():
    async with websockets.serve(handler, "localhost", 8765):
        print("[INFO] WebSocket server started on ws://localhost:8765 ...")
        await asyncio.get_running_loop().create_future()

if __name__ == "__main__":
    asyncio.run(main())