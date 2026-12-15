#!/usr/bin/env python3
"""FH Local Agent: loopback-only, user-started Windows resource and file browser."""
import json, os, secrets, sys, time
from pathlib import Path
from urllib.parse import urlparse, parse_qs, unquote
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
try:
    import psutil
except ImportError:
    print("Missing dependency. Run install-agent.bat first.")
    raise

HOST, PORT = "127.0.0.1", 8765
ALLOWED_ORIGIN = "https://fakhrerddine.github.io"
APP_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "FHNetwork"
APP_DIR.mkdir(parents=True, exist_ok=True)
TOKEN_FILE = APP_DIR / "agent-token.txt"
if TOKEN_FILE.exists():
    TOKEN = TOKEN_FILE.read_text(encoding="utf-8").strip()
else:
    TOKEN = secrets.token_urlsafe(32)
    TOKEN_FILE.write_text(TOKEN, encoding="utf-8")
    try: os.chmod(TOKEN_FILE, 0o600)
    except OSError: pass

ROOTS = {
    "Desktop": Path.home() / "Desktop",
    "Documents": Path.home() / "Documents",
    "Downloads": Path.home() / "Downloads",
    "Pictures": Path.home() / "Pictures",
    "Videos": Path.home() / "Videos",
}

def safe_path(root_name, relative=""):
    if root_name not in ROOTS: raise ValueError("Unknown approved folder.")
    base = ROOTS[root_name].resolve()
    candidate = (base / relative).resolve()
    if candidate != base and base not in candidate.parents:
        raise ValueError("Path is outside the selected approved folder.")
    return candidate

class Handler(BaseHTTPRequestHandler):
    server_version = "FHLocalAgent/1.0"
    def log_message(self, fmt, *args):
        print("[FH Agent] " + (fmt % args))
    def origin(self):
        return self.headers.get("Origin", "")
    def send_headers(self, status=200):
        self.send_response(status)
        if self.origin() == ALLOWED_ORIGIN:
            self.send_header("Access-Control-Allow-Origin", ALLOWED_ORIGIN)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
            self.send_header("Access-Control-Allow-Private-Network", "true")
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
    def send_json(self, payload, status=200):
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_headers(status)
        self.wfile.write(data)
    def do_OPTIONS(self):
        if self.origin() != ALLOWED_ORIGIN:
            self.send_error(403, "Origin not allowed")
            return
        self.send_headers(204)
    def do_GET(self):
        if self.origin() != ALLOWED_ORIGIN:
            self.send_json({"ok": False, "error": "Origin not allowed"}, 403)
            return
        if self.headers.get("Authorization", "") != "Bearer " + TOKEN:
            self.send_json({"ok": False, "error": "Pairing token missing or incorrect"}, 401)
            return
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        try:
            if parsed.path == "/api/health":
                self.send_json({"ok": True, "agent": "FH Local Agent", "version": "1.0", "platform": sys.platform})
            elif parsed.path == "/api/metrics":
                vm = psutil.virtual_memory()
                disk = psutil.disk_usage(Path.home().anchor or "C:\\")
                self.send_json({"ok": True, "cpu_percent": psutil.cpu_percent(interval=0.35),
                    "memory_percent": vm.percent, "memory_used": vm.used, "memory_total": vm.total,
                    "disk_percent": disk.percent, "disk_used": disk.used, "disk_total": disk.total,
                    "uptime_seconds": int(time.time() - psutil.boot_time()),
                    "sampled_at": time.strftime("%Y-%m-%dT%H:%M:%S")})
            elif parsed.path == "/api/roots":
                self.send_json({"ok": True, "roots": {k: str(v) for k, v in ROOTS.items() if v.exists()}})
            elif parsed.path == "/api/list":
                root = params.get("root", [""])[0]
                relative = unquote(params.get("relative", [""])[0])
                folder = safe_path(root, relative)
                if not folder.exists() or not folder.is_dir(): raise ValueError("Folder not found.")
                entries = []
                for p in sorted(folder.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))[:500]:
                    try:
                        st = p.stat()
                        entries.append({"name": p.name, "is_dir": p.is_dir(),
                            "size": st.st_size if p.is_file() else None,
                            "modified": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime))})
                    except OSError: continue
                self.send_json({"ok": True, "root": root, "relative": relative, "entries": entries})
            else:
                self.send_json({"ok": False, "error": "Unknown endpoint"}, 404)
        except (ValueError, OSError) as exc:
            self.send_json({"ok": False, "error": str(exc)}, 400)

def main():
    print("=" * 56)
    print("FH LOCAL AGENT — Windows local session")
    print("Listening only on http://127.0.0.1:%d" % PORT)
    print("Allowed dashboard:", ALLOWED_ORIGIN)
    print("Pairing token (paste into Dashboard; keep private):")
    print(TOKEN)
    print("Press Ctrl+C to stop. No remote command execution is provided.")
    print("=" * 56)
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()

if __name__ == "__main__":
    main()
