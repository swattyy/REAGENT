"""Live Investigation Dashboard Server.

Watches audit logs and findings, broadcasts events to connected
dashboards via WebSocket. Also serves the dashboard HTML.

Usage:
    python live/server.py
    # Then open http://localhost:8800 in your browser
    # Start an investigation in Claude Code — dashboard updates live
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from datetime import datetime, timezone
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from threading import Thread

import websockets
from websockets.server import serve

# Paths
PROJECT_ROOT = Path(__file__).parent.parent
LOGS_DIR = PROJECT_ROOT / "logs"
FINDINGS_FILE = PROJECT_ROOT / "live" / "live_findings.json"
DASHBOARD_FILE = Path(__file__).parent / "index.html"

# Connected clients
CLIENTS: set = set()

# State
EVENTS: list[dict] = []
START_TIME: float | None = None


async def broadcast(event: dict):
    """Send an event to all connected dashboard clients."""
    EVENTS.append(event)
    msg = json.dumps(event)
    if CLIENTS:
        await asyncio.gather(*[c.send(msg) for c in CLIENTS])


async def watch_audit_log():
    """Tail the audit log JSONL file and broadcast new entries."""
    global START_TIME

    # Find the latest audit log
    while True:
        log_files = sorted(LOGS_DIR.glob("audit_*.jsonl"), reverse=True)
        if log_files:
            break
        await asyncio.sleep(1)

    log_file = log_files[0]
    print(f"[LIVE] Watching: {log_file}")

    # Seek to end of file
    last_pos = log_file.stat().st_size
    last_mtime = log_file.stat().st_mtime

    while True:
        try:
            stat = log_file.stat()
            if stat.st_mtime > last_mtime or stat.st_size > last_pos:
                with open(log_file, "r") as f:
                    f.seek(last_pos)
                    new_lines = f.readlines()
                    last_pos = f.tell()
                last_mtime = stat.st_mtime

                for line in new_lines:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        continue

                    if START_TIME is None:
                        START_TIME = time.time()

                    # Determine event type
                    command = entry.get("command", "")
                    args = entry.get("arguments", [])
                    rc = entry.get("return_code", -1)
                    duration = entry.get("duration_ms", 0)

                    # Parse what tool was run
                    tool_name = command
                    tool_detail = ""
                    if "vol" in command:
                        # Extract plugin name
                        for arg in args:
                            if arg.startswith("windows.") or arg.startswith("linux."):
                                tool_detail = arg
                                break
                        tool_name = f"volatility ({tool_detail})" if tool_detail else "volatility"
                    elif "grep" in command or "strings" in command:
                        # Extract pattern
                        for i, arg in enumerate(args):
                            if arg == "-m" or arg == "-iF":
                                continue
                            if not arg.startswith("-") and "/" not in arg:
                                tool_detail = arg[:60]
                                break
                        tool_name = f"string search: {tool_detail}" if tool_detail else "string search"
                    elif "yara" in command:
                        tool_name = "YARA scan"

                    event = {
                        "type": "tool_call",
                        "timestamp": entry.get("timestamp", datetime.now(timezone.utc).isoformat()),
                        "tool": tool_name,
                        "command": command,
                        "args": " ".join(str(a) for a in args)[:200],
                        "return_code": rc,
                        "duration_ms": round(duration, 1),
                        "success": rc == 0,
                        "elapsed": round(time.time() - START_TIME, 1) if START_TIME else 0,
                    }

                    print(f"[LIVE] Tool: {tool_name} (rc={rc}, {duration:.0f}ms)")
                    await broadcast(event)

            # Also check for new log files
            new_files = sorted(LOGS_DIR.glob("audit_*.jsonl"), reverse=True)
            if new_files and new_files[0] != log_file:
                log_file = new_files[0]
                last_pos = 0
                last_mtime = 0
                print(f"[LIVE] Switched to new log: {log_file}")

        except Exception as e:
            print(f"[LIVE] Watch error: {e}")

        await asyncio.sleep(0.5)


async def watch_findings():
    """Watch for new findings and broadcast them."""
    last_count = 0
    last_mtime = 0.0

    while True:
        try:
            if FINDINGS_FILE.exists():
                stat = FINDINGS_FILE.stat()
                if stat.st_mtime > last_mtime:
                    with open(FINDINGS_FILE) as f:
                        findings = json.load(f)
                    last_mtime = stat.st_mtime

                    # Handle file reset (new investigation clears findings)
                    if len(findings) < last_count:
                        last_count = 0

                    if len(findings) > last_count:
                        for finding in findings[last_count:]:
                            event = {
                                "type": "finding",
                                "timestamp": finding.get("recorded_at", datetime.now(timezone.utc).isoformat()),
                                "title": finding.get("title", ""),
                                "confidence": finding.get("confidence", "UNCERTAIN"),
                                "observation": finding.get("observation", ""),
                                "interpretation": finding.get("interpretation", ""),
                                "tools_used": finding.get("tools_used", ""),
                                "elapsed": round(time.time() - START_TIME, 1) if START_TIME else 0,
                            }
                            print(f"[LIVE] Finding: [{finding.get('confidence')}] {finding.get('title', '')[:60]}")
                            await broadcast(event)
                        last_count = len(findings)
        except Exception as e:
            pass

        await asyncio.sleep(1)


async def ws_handler(websocket):
    """Handle a new WebSocket connection."""
    CLIENTS.add(websocket)
    print(f"[LIVE] Client connected ({len(CLIENTS)} total)")

    try:
        # Send all existing events to the new client
        for event in EVENTS:
            await websocket.send(json.dumps(event))

        # Keep connection alive
        async for msg in websocket:
            # Client can send commands if needed
            data = json.loads(msg)
            if data.get("type") == "reset":
                EVENTS.clear()
                global START_TIME
                START_TIME = None
                print("[LIVE] State reset")
    except websockets.exceptions.ConnectionClosed:
        pass
    finally:
        CLIENTS.discard(websocket)
        print(f"[LIVE] Client disconnected ({len(CLIENTS)} total)")


def serve_http():
    """Serve the dashboard HTML on port 8800."""
    os.chdir(Path(__file__).parent)

    class Handler(SimpleHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/" or self.path == "/index.html":
                self.path = "/index.html"
            super().do_GET()

        def log_message(self, format, *args):
            pass  # Suppress HTTP logs

    server = HTTPServer(("0.0.0.0", 8800), Handler)
    print("[LIVE] Dashboard: http://localhost:8800")
    server.serve_forever()


async def main():
    # Ensure logs dir exists
    LOGS_DIR.mkdir(exist_ok=True)

    # Initialize empty findings file
    if not FINDINGS_FILE.exists():
        FINDINGS_FILE.write_text("[]")

    print("[LIVE] ========================================")
    print("[LIVE] FIND EVIL! Live Investigation Dashboard")
    print("[LIVE] ========================================")
    print(f"[LIVE] Dashboard:  http://localhost:8800")
    print(f"[LIVE] WebSocket:  ws://localhost:8801")
    print(f"[LIVE] Watching:   {LOGS_DIR}")
    print("[LIVE] ========================================")
    print()

    # Start HTTP server in background thread
    http_thread = Thread(target=serve_http, daemon=True)
    http_thread.start()

    # Start WebSocket server + watchers
    async with serve(ws_handler, "0.0.0.0", 8801):
        await asyncio.gather(
            watch_audit_log(),
            watch_findings(),
        )


if __name__ == "__main__":
    asyncio.run(main())
