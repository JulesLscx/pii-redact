"""Run the real Codex, pi and opencode against a fake model, with pii-redact.

    uv run python scripts/check_hosts.py [codex-hooks codex-proxy pi opencode]

Nothing leaves this machine and no account is used: every program gets a
configuration folder of its own, and a provider that is a small server in here.
The "model" reads a customer file, writes the address it saw to another file,
and names it in its answer. For each host:

* sent      no request held a real value
* written   the file on disk holds the real address, not a token
* shown     the user reads the real address (Codex hooks cannot do that)
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from piiredact import hosts  # noqa: E402

MAIL, IBAN = "amelia.rooke@example.com", "GB29NWBK60161331926819"
TYPED = "oscar.lindqvist@example.org"
CRM = f"Customer: Ms Amelia Rooke\nEmail: {MAIL}\nIBAN: {IBAN}\n" + "One more line of notes.\n" * int(
    os.environ.get("CHECK_HOSTS_LINES", "0"))
SECRETS = (MAIL, IBAN, "Rooke")
TOKEN_RE = re.compile(r"\[EMAIL_\d+\]")
SHELLS = ("bash", "shell", "exec_command", "shell_command")


class Model(BaseHTTPRequestHandler):
    """Speaks Chat Completions and Responses, streamed."""

    seen: List[str] = []
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args: Any) -> None:
        pass

    def do_GET(self) -> None:
        self._send("application/json", b'{"object": "list", "data": [], "models": []}')

    def do_POST(self) -> None:
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        self.seen.append(raw)
        request = json.loads(raw)
        chat = "messages" in request
        turns = request["messages"] if chat else request.get("input") or []
        results = [t for t in turns if isinstance(t, dict)
                   and (t.get("role") == "tool" or str(t.get("type")).endswith("_call_output"))]
        step = self._step(request.get("tools") or [], len(results), json.dumps(results))
        events = self._chat(step) if chat else self._responses(step)
        body = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" if "type" in e
                       else f"data: {json.dumps(e)}\n\n" for e in events)
        self._send("text/event-stream", (body + ("data: [DONE]\n\n" if chat else "")).encode())

    def _send(self, kind: str, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    @staticmethod
    def _step(tools: List[Any], done: int, results: str) -> Any:
        """The next tool call as ``(name, arguments)``, or the final text."""
        address = (TOKEN_RE.findall(results) or re.findall(re.escape(MAIL), results) or ["nothing"])[0]
        for tool in tools:
            tool = tool.get("function", tool)
            if tool.get("name") in SHELLS and done < 2:
                schema = tool.get("parameters") or {}
                key = "cmd" if "cmd" in schema.get("properties", {}) else "command"
                args = {name: "check" for name in schema.get("required", ())}
                args[key] = ("cat crm.txt", f"printf '%s' '{address}' > out.txt")[done]
                return tool["name"], args
        return f"Done, I used {address}."

    @staticmethod
    def _chat(step: Any) -> List[Dict[str, Any]]:
        def chunk(delta: Any, reason: Any = None) -> Dict[str, Any]:
            return {"id": "c1", "object": "chat.completion.chunk", "created": 1, "model": "fake",
                    "choices": [{"index": 0, "delta": delta, "finish_reason": reason}]}

        if isinstance(step, str):
            parts, reason = [{"role": "assistant", "content": step}], "stop"
        else:
            parts, reason = [{"role": "assistant", "tool_calls": [{
                "index": 0, "id": f"call_{len(Model.seen)}", "type": "function",
                "function": {"name": step[0], "arguments": json.dumps(step[1])}}]}], "tool_calls"
        usage = {"prompt_tokens": 9, "completion_tokens": 9, "total_tokens": 18}
        return [*map(chunk, parts), {**chunk({}, reason), "usage": usage}]

    @staticmethod
    def _responses(step: Any) -> List[Dict[str, Any]]:
        n = len(Model.seen)
        if isinstance(step, str):
            item = {"type": "message", "id": f"msg_{n}", "role": "assistant", "status": "completed",
                    "content": [{"type": "output_text", "text": step, "annotations": []}]}
        else:
            item = {"type": "function_call", "id": f"fc_{n}", "call_id": f"call_{n}", "status": "completed",
                    "name": step[0], "arguments": json.dumps(step[1])}
        answer = {"id": f"resp_{n}", "object": "response", "status": "completed", "output": [item],
                  "usage": {"input_tokens": 9, "output_tokens": 9, "total_tokens": 18}}
        return [
            {"type": "response.created", "response": {**answer, "status": "in_progress", "output": []}},
            {"type": "response.output_item.added", "output_index": 0, "item": item},
            {"type": "response.output_item.done", "output_index": 0, "item": item},
            {"type": "response.completed", "response": answer},
        ]


def codex(home: Path, url: str, hooked: bool) -> Tuple[List[str], Dict[str, str]]:
    (home / "config.toml").write_text(
        'model = "fake"\nmodel_provider = "fake"\n[model_providers.fake]\nname = "fake"\n'
        f'base_url = "{url}/v1"\nwire_api = "responses"\nenv_key = "FAKE_KEY"\n')
    if hooked:
        (home / "hooks.json").write_text(hosts.codex()[1])
    command = ["codex", "exec", "--skip-git-repo-check", "-s", "workspace-write"]
    return command + ["--dangerously-bypass-hook-trust"] * hooked, {"CODEX_HOME": str(home)}


def pi(home: Path, url: str) -> Tuple[List[str], Dict[str, str]]:
    (home / "extensions").mkdir()
    (home / "extensions" / "pii-redact.ts").write_text(hosts.pi()[1])
    (home / "models.json").write_text(json.dumps({"providers": {"fake": {
        "baseUrl": f"{url}/v1", "api": "openai-completions", "apiKey": "x", "models": [{"id": "fake"}]}}}))
    (home / "settings.json").write_text(json.dumps({"compaction": {"keepRecentTokens": 1}}))
    return ["pi", "--provider", "fake", "--model", "fake"], {
        "PI_CODING_AGENT_DIR": str(home), "PI_OFFLINE": "1"}


def opencode(home: Path, url: str) -> Tuple[List[str], Dict[str, str]]:
    folder = home / "config" / "opencode"
    folder.mkdir(parents=True)
    (folder / "opencode.json").write_text(json.dumps({"providers": {"fake": {
        "package": "@opencode/ai/providers/openai-compatible",
        "settings": {"baseURL": f"{url}/v1", "apiKey": "x"}, "models": {"fake": {}}}}}))
    folders = {f"XDG_{name}_HOME": str(home / name.lower()) for name in ("CONFIG", "DATA", "STATE", "CACHE")}
    return ["opencode", "run", "--standalone", "--auto", "-m", "fake/fake"], {**folders, "HOME": str(home)}


def summarise(command: List[str], work: Path, env: Dict[str, str]) -> None:
    """Have pi compact the conversation, and wait for its answer."""
    with subprocess.Popen(command, cwd=work, env=env, text=True, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        timer = threading.Timer(60, process.kill)
        timer.start()
        process.stdin.write('{"type": "compact"}\n')
        process.stdin.flush()
        for line in process.stdout:
            if '"type":"response"' in line.replace(" ", ""):
                break
        timer.cancel()
        process.stdin.close()


def check(name: str, provider: str) -> bool:
    program = name.split("-")[0]
    if not shutil.which(program):
        print(f"{name:12} not installed")
        return True
    Model.seen.clear()
    with tempfile.TemporaryDirectory() as folder:
        home, work = Path(folder, "home"), Path(folder, "work")
        home.mkdir()
        work.mkdir()
        (work / "crm.txt").write_text(CRM)
        env = {**os.environ, "PII_REDACT_DB": str(home / "vault.db"), "FAKE_KEY": "x",
               "PYTHONPATH": str(ROOT)}
        shim = home / "bin" / "piiredact"
        shim.parent.mkdir()
        shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m piiredact.cli "$@"\n')
        shim.chmod(0o755)
        env["PATH"] = f"{shim.parent}{os.pathsep}{env['PATH']}"
        proxy, url = None, provider
        try:
            if name in ("codex-proxy", "opencode"):
                proxy = subprocess.Popen([str(shim), "proxy", "--port", "0", "--upstream", provider],
                                         env=env, stderr=subprocess.PIPE, text=True)
                url = proxy.stderr.readline().split()[-1]
            if program == "codex":
                command, extra = codex(home, url, name == "codex-hooks")
            else:
                command, extra = {"pi": pi, "opencode": opencode}[program](home, url)
            # Hooks cannot rewrite what is typed, so nothing personal is typed there.
            prompt = "Copy the address" + ("" if name == "codex-hooks" else f" and tell {TYPED}")
            env.update(extra)

            def run(arguments: List[str], text: str = "") -> Any:
                return subprocess.run(arguments, cwd=work, env=env, input=text, text=True,
                                      capture_output=True, timeout=90)

            done = run([*command, *(["-p"] if program == "pi" else []), prompt])
            answer = done.stdout
            if program == "pi":
                before = len(Model.seen)
                summarise([*command, "--continue", "--mode", "rpc"], work, env)
                if len(Model.seen) == before:
                    print("pi           no summary was requested: that part is not checked")
        finally:
            if proxy:
                proxy.terminate()
                proxy.wait()
        out = work / "out.txt"
        written = out.read_text() if out.exists() else "no file"
    sent = "".join(Model.seen)
    leaked = [value for value in (*SECRETS, TYPED) if value in sent]
    results = {"sent": not leaked and len(Model.seen) >= 3, "written": written == MAIL}
    if name != "codex-hooks":
        results["shown"] = MAIL in answer
    print(f"{name:12} " + "  ".join(f"{key} {'ok' if ok else 'FAILED'}" for key, ok in results.items())
          + f"  ({len(Model.seen)} requests)")
    if not all(results.values()):
        print(f"  leaked {leaked}, written {written!r}, answer {answer[-300:]!r}\n  {done.stderr[-1500:]}")
    return all(results.values())


def main() -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Model)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    names = sys.argv[1:] or ["codex-hooks", "codex-proxy", "pi", "opencode"]
    return 0 if all([check(name, f"http://127.0.0.1:{server.server_port}") for name in names]) else 1


if __name__ == "__main__":
    sys.exit(main())
