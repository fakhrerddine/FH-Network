# FH Network - Windows Agent V1.1
# Local read-only device and network monitor.
# No remote connection, upload, or system configuration changes.

$ErrorActionPreference = "Stop"

$OS = Get-WmiObject Win32_OperatingSystem
$Computer = Get-WmiObject Win32_ComputerSystem
$Adapters = Get-NetAdapter

$Folder = Join-Path $env:USERPROFILE "FH-Network"
if (!(Test-Path $Folder)) {
    New-Item -Path $Folder -ItemType Directory -Force | Out-Null
}

$Network = @(
    foreach ($Adapter in $Adapters) {
        $IPv4 = @(
            Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $Adapter.ifIndex -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -ne "127.0.0.1" } |
            ForEach-Object { $_.IPAddress }
        )
        [PSCustomObject]@{
            Name = $Adapter.Name
            Status = [string]$Adapter.Status
            IPv4 = $IPv4
        }
    }
)

$Report = [PSCustomObject]@{
    Agent = "FH Windows Agent"
    Version = "1.1"
    Device = $Computer.Name
    OperatingSystem = $OS.Caption
    RAM_GB = [math]::Round($Computer.TotalPhysicalMemory / 1GB, 2)
    Network = $Network
    Status = "LOCAL"
    Mode = "READ_ONLY"
}

$ReportPath = Join-Path $Folder "device-status.json"
$Report | ConvertTo-Json -Depth 5 | Out-File $ReportPath -Encoding UTF8

Clear-Host
Write-Host "================================="
Write-Host "       FH NETWORK AGENT V1.1"
Write-Host "================================="
Write-Host ""
Write-Host "DEVICE INFORMATION"
Write-Host "---------------------------------"
Write-Host "Device : $($Computer.Name)"
Write-Host "System : $($OS.Caption)"
Write-Host "RAM GB : $($Report.RAM_GB)"
Write-Host ""
Write-Host "NETWORK ADAPTERS"
Write-Host "---------------------------------"
foreach ($Adapter in $Network) {
    Write-Host "$($Adapter.Name) : $($Adapter.Status)"
    if ($Adapter.IPv4.Count -gt 0) {
        Write-Host "IPv4 : $($Adapter.IPv4 -join ', ')"
    }
}
Write-Host ""
Write-Host "Agent Status : RUNNING (LOCAL)"
Write-Host "Mode         : READ ONLY"
Write-Host "Report       : $ReportPath"
Write-Host "No remote connection or upload."
Write-Host "================================="
Read-Host "Press Enter to close"
