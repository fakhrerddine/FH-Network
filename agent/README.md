# FH Local Agent — Windows 10 x64

## Current capabilities
- Local CPU, memory, system-disk usage and uptime metrics.
- Read-only browsing of Desktop, Documents, Downloads, Pictures and Videos.
- Binds only to 127.0.0.1; it is not exposed to the LAN or internet.
- Requires a random pairing token and accepts browser requests only from the official FH GitHub Pages origin.
- Does not execute shell commands, install software, delete files, read file contents, or upload files.

## Install
1. Install Python 3 for Windows (64-bit) if it is not already installed. During setup, enable Add Python to PATH.
2. Run install-agent.bat.
3. Run start-agent.bat when you want to use local Dashboard functions.
4. Copy the pairing token printed in the console into the FH Dashboard Local Agent panel. Keep the token private.
5. Leave the console window open while using local features. Close it to stop the agent.

Token file: %LOCALAPPDATA%\FHNetwork\agent-token.txt

## Notes
- This first release is a user-started local agent, not a Windows service and not an EXE installer.
- The Dashboard must be opened from https://fakhrerddine.github.io/FH-Network/.
- If the browser blocks local-network access, allow the prompt for the FH site and retry.
