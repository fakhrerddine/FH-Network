#!/usr/bin/env python3
"""FH Local Agent: loopback-only, user-started Windows resource and file browser."""
import hashlib, json, os, re, secrets, shutil, stat, sys, time, zipfile
from pathlib import PurePosixPath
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
    base_raw = ROOTS[root_name]
    base = base_raw.resolve()
    rel = str(relative or "").replace("\\", "/")
    parts = [part for part in rel.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts) or rel.startswith("/"):
        raise ValueError("Parent or absolute paths are not allowed.")
    current = base_raw
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("Symbolic links are not allowed.")
    candidate = current.resolve()
    if candidate != base and base not in candidate.parents:
        raise ValueError("Path is outside the selected approved folder.")
    return candidate

def create_verified_backup(payload):
    source_root = str(payload.get("source_root", ""))
    source_relative = str(payload.get("source_relative", ""))
    dest_root = str(payload.get("destination_root", ""))
    dest_relative = str(payload.get("destination_relative", ""))
    archive_name = str(payload.get("archive_name", "")).strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,99}", archive_name):
        raise ValueError("Archive name must use 1–100 letters, numbers, spaces, dots, dashes or underscores.")
    if archive_name.lower().endswith(".zip"):
        archive_name = archive_name[:-4]
    if not archive_name or archive_name in (".", ".."):
        raise ValueError("Enter a valid archive name.")
    source = safe_path(source_root, source_relative)
    destination = safe_path(dest_root, dest_relative)
    if not source.exists() or not (source.is_file() or source.is_dir()):
        raise ValueError("The selected source does not exist or is not a file/folder.")
    if not destination.exists() or not destination.is_dir():
        raise ValueError("The destination folder must already exist.")
    if source.is_symlink() or destination.is_symlink():
        raise ValueError("Symbolic links are not allowed.")
    if source.is_dir() and (destination == source or source in destination.parents):
        raise ValueError("Choose a destination outside the source folder to avoid including the backup in itself.")
    files = []
    total = 0
    if source.is_file():
        candidates = [source]
        arc_base = source.name
    else:
        candidates = []
        for current, dirs, names in os.walk(source, followlinks=False):
            current_path = Path(current)
            dirs[:] = [d for d in dirs if not (current_path / d).is_symlink()]
            for name in names:
                p = current_path / name
                if p.is_symlink():
                    continue
                if p.is_file():
                    candidates.append(p)
        arc_base = source.name or "backup"
    for p in candidates:
        try:
            size = p.stat().st_size
        except OSError:
            continue
        total += size
        if total > 2 * 1024 * 1024 * 1024:
            raise ValueError("Backup source exceeds the 2 GB safety limit.")
        files.append((p, p.name if source.is_file() else str(Path(arc_base) / p.relative_to(source))))
    if not files:
        raise ValueError("The selected source contains no regular files to back up.")
    target = destination / (archive_name + ".zip")
    if target.exists():
        raise ValueError("A backup with this name already exists. Choose a new name; existing files are never overwritten.")
    created = False
    try:
        with open(target, "xb") as raw:
            created = True
            with zipfile.ZipFile(raw, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
                for path, arcname in files:
                    zf.write(path, arcname)
        with zipfile.ZipFile(target, "r") as zf:
            bad_member = zf.testzip()
            if bad_member:
                raise ValueError("ZIP integrity check failed at " + bad_member)
        digest = hashlib.sha256()
        with open(target, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                digest.update(chunk)
        return {"ok": True, "archive_name": target.name, "destination_root": dest_root,
                "destination_relative": dest_relative, "archive_size": target.stat().st_size,
                "file_count": len(files), "source_size": total, "sha256": digest.hexdigest(),
                "verified": True, "created_at": time.strftime("%Y-%m-%dT%H:%M:%S")}
    except Exception:
        if created:
            try: target.unlink()
            except OSError: pass
        raise


def inspect_restore_archive(payload):
    archive_root = str(payload.get("archive_root", ""))
    archive_relative = str(payload.get("archive_relative", ""))
    archive = safe_path(archive_root, archive_relative)
    if not archive.exists() or not archive.is_file() or archive.suffix.lower() != ".zip":
        raise ValueError("Select an existing ZIP archive inside an approved folder.")
    if archive.is_symlink() or archive.stat().st_size > 2 * 1024 * 1024 * 1024:
        raise ValueError("ZIP archive is a symbolic link or exceeds the 2 GB limit.")
    entries = []
    total_size = 0
    seen = set()
    with zipfile.ZipFile(archive, "r") as zf:
        infos = zf.infolist()
        if not infos or len(infos) > 10000:
            raise ValueError("ZIP must contain between 1 and 10,000 entries.")
        for info in infos:
            raw = info.filename
            if not raw or "\\" in raw or raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
                raise ValueError("ZIP contains an unsafe absolute or malformed path.")
            parts = [part for part in raw.rstrip("/").split("/") if part not in ("", ".")]
            if not parts or any(part == ".." or ":" in part for part in parts):
                raise ValueError("ZIP contains a path traversal or invalid path.")
            normalized = "/".join(parts)
            if normalized.casefold() in seen:
                raise ValueError("ZIP contains duplicate paths.")
            seen.add(normalized.casefold())
            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                raise ValueError("ZIP contains a symbolic link; restore was blocked.")
            if info.flag_bits & 1:
                raise ValueError("Encrypted ZIP entries are not supported.")
            if info.file_size < 0 or info.file_size > 2 * 1024 * 1024 * 1024:
                raise ValueError("ZIP contains an entry exceeding the 2 GB limit.")
            total_size += info.file_size
            if total_size > 2 * 1024 * 1024 * 1024:
                raise ValueError("Uncompressed ZIP contents exceed the 2 GB safety limit.")
            entries.append({"name": normalized, "directory": info.is_dir(),
                            "size": info.file_size})
        bad_member = zf.testzip()
        if bad_member:
            raise ValueError("ZIP integrity check failed at " + bad_member)
    digest = hashlib.sha256()
    with open(archive, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return {"archive": archive, "entries": entries, "total_size": total_size,
            "sha256": digest.hexdigest()}

def restore_verified_backup(payload):
    inspected = inspect_restore_archive(payload)
    destination_root = str(payload.get("destination_root", ""))
    destination_relative = str(payload.get("destination_relative", ""))
    restore_folder = str(payload.get("restore_folder", "")).strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,79}", restore_folder) or restore_folder in (".", ".."):
        raise ValueError("Restore folder must use 1–80 letters, numbers, spaces, dots, dashes or underscores.")
    parent = safe_path(destination_root, destination_relative)
    if not parent.exists() or not parent.is_dir() or parent.is_symlink():
        raise ValueError("The restore destination must be an existing approved folder.")
    target = parent / restore_folder
    if target.exists():
        raise ValueError("The restore folder already exists. Choose a new name; existing files are never overwritten.")
    staging = parent / (".fh-restore-" + secrets.token_hex(12))
    created_files = 0
    try:
        staging.mkdir()
        with zipfile.ZipFile(inspected["archive"], "r") as zf:
            for info in zf.infolist():
                raw = info.filename
                parts = [part for part in raw.rstrip("/").split("/") if part not in ("", ".")]
                output = staging.joinpath(*parts)
                resolved = output.resolve()
                if resolved != staging.resolve() and staging.resolve() not in resolved.parents:
                    raise ValueError("ZIP path escaped the restore staging folder.")
                if info.is_dir():
                    output.mkdir(parents=True, exist_ok=True)
                    continue
                output.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, open(output, "xb") as dst:
                    shutil.copyfileobj(src, dst, length=1024 * 1024)
                created_files += 1
        if target.exists():
            raise ValueError("The restore folder appeared during the operation; no existing data was overwritten.")
        os.replace(str(staging), str(target))
        return {"ok": True, "restored_folder": restore_folder,
                "destination_root": destination_root, "destination_relative": destination_relative,
                "file_count": created_files, "total_size": inspected["total_size"],
                "archive_sha256": inspected["sha256"], "restored_at": time.strftime("%Y-%m-%dT%H:%M:%S")}
    except Exception:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        raise


def import_selected_file(payload):
    root = str(payload.get("root", ""))
    relative = str(payload.get("relative", ""))
    filename = str(payload.get("filename", ""))
    expected_size = payload.get("size")
    expected_hash = str(payload.get("sha256", "")).lower()
    encoded = payload.get("content_base64", "")
    if not isinstance(filename, str) or filename in ("", ".", "..") or Path(filename).name != filename or "/" in filename or "\\\\" in filename:
        raise ValueError("A plain filename is required; folder paths are not accepted as filenames.")
    if not re.fullmatch(r"[A-Fa-f0-9]{64}", expected_hash):
        raise ValueError("A valid SHA-256 checksum is required.")
    if not isinstance(expected_size, int) or expected_size < 0 or expected_size > 20 * 1024 * 1024:
        raise ValueError("File exceeds the 20 MB per-file limit.")
    if not isinstance(encoded, str) or len(encoded) > 28 * 1024 * 1024:
        raise ValueError("Encoded file payload exceeds the import limit.")
    import base64
    try:
        content = base64.b64decode(encoded, validate=True)
    except Exception:
        raise ValueError("File payload is not valid base64.")
    if len(content) != expected_size:
        raise ValueError("File size check failed; nothing was saved.")
    actual_hash = hashlib.sha256(content).hexdigest()
    if actual_hash != expected_hash:
        raise ValueError("SHA-256 check failed; nothing was saved.")
    folder = safe_path(root, relative)
    if not folder.exists() or not folder.is_dir() or folder.is_symlink():
        raise ValueError("Choose an existing folder inside an approved location.")
    target = folder / filename
    try:
        with open(target, "xb") as out:
            out.write(content)
            out.flush()
            os.fsync(out.fileno())
    except FileExistsError:
        raise ValueError("A file with this name already exists. It was not overwritten.")
    except Exception:
        try:
            if target.exists():
                target.unlink()
        except OSError:
            pass
        raise
    if target.stat().st_size != expected_size:
        try: target.unlink()
        except OSError: pass
        raise ValueError("Saved file size verification failed; incomplete file removed.")
    return {"ok": True, "filename": filename, "root": root, "relative": relative,
            "size": expected_size, "sha256": actual_hash, "verified": True,
            "saved_at": time.strftime("%Y-%m-%dT%H:%M:%S")}


class Handler(BaseHTTPRequestHandler):
    server_version = "FHLocalAgent/1.3"
    def log_message(self, fmt, *args):
        print("[FH Agent] " + (fmt % args))
    def origin(self):
        return self.headers.get("Origin", "")
    def send_headers(self, status=200):
        self.send_response(status)
        if self.origin() == ALLOWED_ORIGIN:
            self.send_header("Access-Control-Allow-Origin", ALLOWED_ORIGIN)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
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
                self.send_json({"ok": True, "agent": "FH Local Agent", "version": "1.3", "platform": sys.platform})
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

    def do_POST(self):
        if self.origin() != ALLOWED_ORIGIN:
            self.send_json({"ok": False, "error": "Origin not allowed"}, 403)
            return
        if self.headers.get("Authorization", "") != "Bearer " + TOKEN:
            self.send_json({"ok": False, "error": "Pairing token missing or incorrect"}, 401)
            return
        endpoint = urlparse(self.path).path
        if endpoint not in ("/api/backup", "/api/restore/inspect", "/api/restore", "/api/import"):
            self.send_json({"ok": False, "error": "Unknown endpoint"}, 404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 28 * 1024 * 1024:
                raise ValueError("Invalid request size; file imports are limited to 20 MB.")
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("Invalid request.")
            if endpoint == "/api/backup":
                result = create_verified_backup(payload)
            elif endpoint == "/api/restore/inspect":
                inspected = inspect_restore_archive(payload)
                result = {"ok": True, "archive_name": inspected["archive"].name,
                          "file_count": len(inspected["entries"]),
                          "total_size": inspected["total_size"], "sha256": inspected["sha256"],
                          "entries": inspected["entries"][:200],
                          "entries_truncated": len(inspected["entries"]) > 200}
            elif endpoint == "/api/restore":
                result = restore_verified_backup(payload)
            else:
                result = import_selected_file(payload)
            self.send_json(result)
        except (ValueError, OSError, RuntimeError, zipfile.BadZipFile, json.JSONDecodeError) as exc:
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
