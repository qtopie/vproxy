param(
    [string]$Version = "latest",
    [string]$InstallDir = "$env:LOCALAPPDATA\vproxy\bin",
    [switch]$WithGui
)

$ErrorActionPreference = "Stop"
$Repo = if ($env:VPROXY_REPO) { $env:VPROXY_REPO } else { "qtopie/vproxy" }

$Arch = switch ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture) {
    "X64"   { "amd64" }
    "Arm64" { "arm64" }
    default { throw "Unsupported architecture: $_" }
}

if ($Version -eq "latest") {
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest"
    $Version = $Release.tag_name
}

$BaseUrl = "https://github.com/$Repo/releases/download/$Version"
$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("vproxy-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

function Verify-Sha256 {
    param([string]$FilePath, [string]$ChecksumsPath)
    $Name = [System.IO.Path]::GetFileName($FilePath)
    $Line = Get-Content $ChecksumsPath | Where-Object { $_ -match "\s+$([regex]::Escape($Name))$" } | Select-Object -First 1
    if (-not $Line) { throw "Checksum entry not found for $Name" }
    $Expected = ($Line -split "\s+")[0].ToLowerInvariant()
    $Actual = (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        throw "SHA256 mismatch for $Name (expected $Expected, got $Actual)"
    }
}

try {
    $ChecksumsFile = Join-Path $TempDir "checksums.txt"
    Invoke-WebRequest -Uri "$BaseUrl/checksums.txt" -OutFile $ChecksumsFile

    $CliZip = "vproxy_windows_$Arch.zip"
    $CliZipPath = Join-Path $TempDir $CliZip
    Write-Host "Downloading $CliZip ($Version)..."
    Invoke-WebRequest -Uri "$BaseUrl/$CliZip" -OutFile $CliZipPath
    Verify-Sha256 -FilePath $CliZipPath -ChecksumsPath $ChecksumsFile
    Expand-Archive -Path $CliZipPath -DestinationPath $InstallDir -Force
    Write-Host "Installed: $InstallDir\vproxy.exe"

    if ($WithGui) {
        $GuiZip = "vproxy-gui_windows_$Arch.zip"
        $GuiZipPath = Join-Path $TempDir $GuiZip
        Write-Host "Downloading $GuiZip ($Version)..."
        Invoke-WebRequest -Uri "$BaseUrl/$GuiZip" -OutFile $GuiZipPath
        Verify-Sha256 -FilePath $GuiZipPath -ChecksumsPath $ChecksumsFile
        Expand-Archive -Path $GuiZipPath -DestinationPath $InstallDir -Force
        Write-Host "Installed: $InstallDir\vproxy-gui.exe"
    }

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not ($UserPath -split ";" | Where-Object { $_ -eq $InstallDir })) {
        [Environment]::SetEnvironmentVariable("Path", "$UserPath;$InstallDir", "User")
        Write-Host "Added $InstallDir to user PATH (restart terminal to take effect)."
    }
}
finally {
    Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
}
