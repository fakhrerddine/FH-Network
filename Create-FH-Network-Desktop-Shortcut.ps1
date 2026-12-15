$ErrorActionPreference = "Stop"
$desktop = [Environment]::GetFolderPath("Desktop")
$shortcutPath = Join-Path $desktop "FH NETWORK.lnk"
$url = "https://fakhrerddine.github.io/FH-Network/"
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = $url
$shortcut.Description = "Open FH NETWORK Unified Cloud Console"
$shortcut.WorkingDirectory = $desktop
$edge = Join-Path $env:ProgramFiles(x86) "Microsoft\Edge\Application\msedge.exe"
$chrome = Join-Path $env:ProgramFiles "Google\Chrome\Application\chrome.exe"
if (Test-Path $edge) { $shortcut.IconLocation = "$edge,0" }
elseif (Test-Path $chrome) { $shortcut.IconLocation = "$chrome,0" }
else { $shortcut.IconLocation = "$env:SystemRoot\System32\shell32.dll,220" }
$shortcut.Save()
Write-Host "FH NETWORK shortcut created on your Desktop." -ForegroundColor Green
Write-Host $shortcutPath
