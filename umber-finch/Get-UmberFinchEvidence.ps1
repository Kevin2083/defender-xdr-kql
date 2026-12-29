<#
.SYNOPSIS
    Looks for local evidence of Claude Desktop's "Umber Finch" device check on Windows.
.DESCRIPTION
    Read-only. No network calls, no downloads, no changes to anything it inspects.
    Checks installed builds, saved record files and Claude Desktop logs.
    Prints file paths and timestamps only. It never prints record contents, which can
    hold keys and an account hash.

    "No evidence found" does not prove the check never ran. Logs rotate and the
    record files are not always written.
.PARAMETER AllUsers
    Check every profile under C:\Users. Run elevated, or other profiles will be unreadable.
.EXAMPLE
    .\Get-UmberFinchEvidence.ps1
.EXAMPLE
    .\Get-UmberFinchEvidence.ps1 -AllUsers | Export-Csv .\umber-finch.csv -NoTypeInformation
#>
[CmdletBinding()]
param([switch]$AllUsers)

$AffectedBuilds = '^(19\.(28495|56994)\.\d+|19\.39161\.[0-7]|20\.3155\.[01]|20\.5529\.0)(\.0)?$'
$Records = @{
    'umber-finch.json'   = '1 - Check started'
    'umber-finch-2.json' = '2 - Module activated'
    'umber-finch-3.json' = '3 - Report accepted'
}
$script:Unreadable = 0

function New-Finding($User, $Signal, $Detail, $TimeUtc) {
    [PSCustomObject]@{
        Computer = [Environment]::MachineName
        User     = $User
        Signal   = $Signal
        TimeUtc  = $TimeUtc
        Detail   = $Detail
    }
}

function Get-SafeItem([string]$Path, [switch]$Recurse) {
    if (-not (Test-Path -LiteralPath $Path -ErrorAction SilentlyContinue)) { return }
    $err = @()
    Get-ChildItem -LiteralPath $Path -Force -Recurse:$Recurse -ErrorAction SilentlyContinue -ErrorVariable err
    $script:Unreadable += @($err).Count
}

function Read-LogLine([string]$Path) {
    # Shared read, so it works while Claude Desktop is open. Handles rotated .gz logs.
    $stream = $null
    $reader = $null
    try {
        $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
        $stream = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
        if ($Path -like '*.gz') {
            $stream = [IO.Compression.GZipStream]::new($stream, [IO.Compression.CompressionMode]::Decompress)
        }
        $reader = [IO.StreamReader]::new($stream)
        while ($null -ne ($line = $reader.ReadLine())) { $line }
    } catch {
        $script:Unreadable++
        Write-Verbose "Could not read $Path : $($_.Exception.Message)"
    } finally {
        if ($reader) { $reader.Dispose() } elseif ($stream) { $stream.Dispose() }
    }
}

# Profiles to check
if ($AllUsers) {
    $Profiles = Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notin 'Public', 'Default' } |
        ForEach-Object {
            [PSCustomObject]@{
                User    = $_.Name
                Local   = Join-Path $_.FullName 'AppData\Local'
                Roaming = Join-Path $_.FullName 'AppData\Roaming'
            }
        }
} else {
    $Profiles = [PSCustomObject]@{
        User    = [Environment]::UserName
        Local   = $env:LOCALAPPDATA
        Roaming = $env:APPDATA
    }
}

$Findings = @(
    # Installed MSIX builds
    try {
        if ($AllUsers) { $appx = Get-AppxPackage -AllUsers -Name '*Claude*' -ErrorAction Stop }
        else { $appx = Get-AppxPackage -Name '*Claude*' -ErrorAction Stop }
        foreach ($a in $appx) {
            $signal = 'Info - Installed build not on affected list'
            if ("$($a.Version)" -match $AffectedBuilds) { $signal = '0 - Affected build installed' }
            New-Finding '' $signal "MSIX $($a.Version)" $null
        }
    } catch {
        $script:Unreadable++
        Write-Warning "MSIX inventory failed: $($_.Exception.Message)"
    }

    foreach ($p in $Profiles) {
        # Older per-user installs keep each build in an app-<version> folder
        $appDirs = Get-SafeItem (Join-Path $p.Local 'AnthropicClaude') |
            Where-Object { $_.PSIsContainer -and $_.Name -like 'app-*' }
        foreach ($d in $appDirs) {
            $version = $d.Name -replace '^app-', ''
            if ($version -match $AffectedBuilds) {
                New-Finding $p.User '0 - Affected build installed' "Per-user $version" $null
            }
        }

        # Data folders, including the MSIX-redirected copies
        $locals = @($p.Local)
        $roams = @($p.Roaming)
        $packages = Get-SafeItem (Join-Path $p.Local 'Packages') | Where-Object { $_.Name -like '*Claude_*' }
        foreach ($k in $packages) {
            $locals += Join-Path $k.FullName 'LocalCache\Local'
            $roams += Join-Path $k.FullName 'LocalCache\Roaming'
        }

        $data = @()
        $logDirs = @()
        foreach ($r in $roams) { $data += Join-Path $r 'Claude' }
        foreach ($l in $locals) {
            $root = Join-Path $l 'Claude-Data'
            $data += $root
            $data += @(Get-SafeItem $root |
                Where-Object { $_.PSIsContainer -and $_.Name -like '*claude_*' } |
                ForEach-Object { $_.FullName })
            $logDirs += Join-Path $l 'Claude\logs'
        }
        foreach ($d in $data) { $logDirs += Join-Path $d 'logs' }

        foreach ($d in ($data | Sort-Object -Unique)) {
            foreach ($name in $Records.Keys) {
                $file = Join-Path $d $name
                if (Test-Path -LiteralPath $file -ErrorAction SilentlyContinue) {
                    $item = Get-Item -LiteralPath $file -Force
                    New-Finding $p.User $Records[$name] $item.FullName $item.LastWriteTimeUtc
                }
            }
        }

        foreach ($d in ($logDirs | Sort-Object -Unique)) {
            $logs = Get-SafeItem $d -Recurse | Where-Object { -not $_.PSIsContainer -and $_.Name -like '*.log*' }
            foreach ($log in $logs) {
                $count = 0
                $first = 'unknown'
                Read-LogLine $log.FullName | ForEach-Object {
                    if ($_.Contains('[umber-finch] worker forked')) {
                        $count++
                        if ($first -eq 'unknown' -and $_ -match '^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d') { $first = $Matches[0] }
                    }
                }
                if ($count) {
                    New-Finding $p.User '2 - Module activated' "$($log.FullName) ($count log lines, first logged $first)" $null
                }
            }
        }
    }
)

$Findings | Sort-Object Signal -Descending

if (-not ($Findings | Where-Object { $_.Signal -match '^[1-3]' })) {
    Write-Warning 'No sign of the check in records or logs. That is not proof it never ran.'
}
if ($script:Unreadable) {
    Write-Warning "$($script:Unreadable) item(s) could not be read, so this result is incomplete."
}
