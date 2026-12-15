# FH Local Agent — Windows 10 x64

## Current capabilities
- Local CPU, memory, system-disk usage and uptime metrics.
- Read-only listing of Desktop, Documents, Downloads, Pictures and Videos.
- Creates local ZIP backups from those approved folders, then checks ZIP integrity and calculates SHA-256.
- Inspects ZIP archives before restore, rejects unsafe paths and symbolic links, and restores into a new folder without overwriting existing files.
- Binds only to 127.0.0.1; it is not exposed to the LAN or internet.
- Requires a random pairing token and accepts browser requests only from the official FH GitHub Pages origin.
- Does not execute shell commands, delete source files, overwrite an existing backup, or upload file contents. Creating a ZIP necessarily reads the selected source files locally.

## Install
1. Install Python 3 for Windows (64-bit) if it is not already installed. During setup, enable Add Python to PATH.
2. Run install-agent.bat.
3. Run start-agent.bat when you want to use local Dashboard functions.
4. Copy the pairing token printed in the console into the FH Dashboard Local Agent panel. Keep the token private.
5. Leave the console window open while using local features. Close it to stop the agent.

Token file: %LOCALAPPDATA%\FHNetwork\agent-token.txt

## Local ZIP backups
- In Storage & Backups, choose an approved source and an existing destination folder.
- Relative paths are optional; leave blank to use the selected root folder.
- Each backup is limited to 2 GB of source data. Symbolic links are skipped or rejected.
- The destination must be outside the selected source folder. Existing ZIP names are never overwritten; choose a new name for each backup.
- A successful result is recorded in FH Cloud with file count, size and SHA-256. If cloud logging fails, the local ZIP may still have been created; check the destination before retrying.
- Restore first uses **Inspect ZIP contents**. Only after inspection can the user confirm **Restore into new folder**.
- Restore is limited to approved folders and 2 GB uncompressed content / 10,000 ZIP entries. It rejects encrypted archives, unsafe paths, duplicate paths and symbolic links.
- Restore creates a new destination folder. If the folder already exists, choose another name; existing files are never overwritten.
- A successful restore is recorded in FH Cloud. The ZIP itself stays local and is not uploaded.

## Notes
- This first release is a user-started local agent, not a Windows service and not an EXE installer.
- The Dashboard must be opened from https://fakhrerddine.github.io/FH-Network/.
- If the browser blocks local-network access, allow the prompt for the FH site and retry.
