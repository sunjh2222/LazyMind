[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$OutputPath,
    [string[]]$PackagePaths = @(
        'validation\a\releases\windows-amd64-0.5.403\package.exe',
        'validation\b\releases\windows-amd64-0.5.404\package.exe'
    )
)

$ErrorActionPreference = 'Stop'
if (-not $IsWindows -or $env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Collect installer diagnostics only on a disposable GitHub-hosted Windows runner.'
}

function Format-EventHex([string]$Value, [int]$MaxDigits) {
    $digits = $Value -replace '^0x', ''
    if ($digits -match "^[0-9a-f]{1,$MaxDigits}$") {
        return '0x' + $digits.ToLowerInvariant()
    }
    return $null
}

function Read-InstallerLog([string]$Path, [switch]$Maintenance) {
    $file = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($file -and $file.PSIsContainer) { $file = $null }
    $lines = @()
    if ($file) {
        $lines = @(foreach ($line in Get-Content -LiteralPath $Path -Tail 80 -ErrorAction SilentlyContinue) {
            if ($Maintenance) {
                # The remainder can contain machine paths or process arguments.
                if ($line -match '^(\[\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\] (?:installer preflight (?:passed|failed)|(?:pre-purge force-stop|force-stop|scan) (?:completed|failed)))') {
                    $Matches[1]
                }
            } elseif ($line -match '^(Starting Electron installer warmup \(timeout=\d+s\)\.|Electron installer warmup returned exit code -?\d+\.|Warmup process check returned exit code -?\d+)(?:$|:)') {
                $Matches[1]
            }
        })
    }
    return [ordered]@{
        present = [bool]$file
        sizeBytes = if ($file) { $file.Length } else { $null }
        lastWriteUtc = if ($file) { $file.LastWriteTimeUtc.ToString('o') } else { $null }
        entries = $lines
    }
}

$packagePaths = @($PackagePaths | ForEach-Object { [IO.Path]::GetFullPath($_) })
$installRoot = Join-Path $env:LOCALAPPDATA 'Programs\LazyMind'
$dataRoot = Join-Path $env:LOCALAPPDATA 'LazyMind'
$from = (Get-Date).AddMinutes(-30)
$logStatus = 'readable'
try {
    $events = @(Get-WinEvent -FilterHashtable @{
        LogName = 'Application'
        ProviderName = @('Application Error', 'Windows Error Reporting')
        Id = @(1000, 1001)
        StartTime = $from
    })
} catch {
    $events = @()
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
        $logStatus = 'unavailable'
    }
}

# Event 1001 does not necessarily identify the faulting PID. Link it to 1000
# only when both provide the same report ID and application name.
$linkedReports = @{}
$failures = @(foreach ($event in $events | Sort-Object Id, TimeCreated) {
    if (($event.Id -eq 1000 -and $event.ProviderName -ne 'Application Error') -or
        ($event.Id -eq 1001 -and $event.ProviderName -ne 'Windows Error Reporting')) { continue }
    $data = @{}
    $xml = [xml]$event.ToXml()
    foreach ($field in $xml.SelectNodes('/*[local-name()="Event"]/*[local-name()="EventData"]/*[local-name()="Data"]')) {
        $data[$field.GetAttribute('Name')] = $field.InnerText
    }
    $reportGuid = [Guid]::Empty
    $hasReport = [Guid]::TryParse([string]($data['ReportId'] ?? $data['IntegratorReportId']), [ref]$reportGuid) -and $reportGuid -ne [Guid]::Empty
    $app = [string]($data['AppName'] ?? $data['P1'])
    if ($app -notmatch '^(?:package|LazyMind(?:App)?|LazyMind-windows-x64-installer(?:-[A-Za-z0-9.-]+)?|Uninstall LazyMind|lazymind-installer-maintenance)\.exe$') {
        continue
    }
    $processId = $null
    if ($event.Id -eq 1000) {
        $appPath = [string]$data['AppPath'] -replace '^\\\\\?\\', ''
        if ($app -eq 'package.exe' -and $appPath -notin $packagePaths) { continue }
        $module = $data['ModuleName']
        $exception = $data['ExceptionCode']
        $offset = $data['FaultingOffset']
        if ($data['ProcessId'] -match '^(?:0x[0-9a-f]{1,8}|[0-9]{1,10})$') { $processId = $data['ProcessId'] }
        if ($hasReport) { $linkedReports[$reportGuid] = @{ app = $app; processId = $processId } }
    } else {
        $reportedCrash = if ($hasReport) { $linkedReports[$reportGuid] } else { $null }
        $linkedCrash = $null -ne $reportedCrash -and $reportedCrash.app -eq $app
        if ($app -eq 'package.exe' -and -not $linkedCrash) { continue }
        if ($linkedCrash) { $processId = $reportedCrash.processId }
        $module = $data['P4']
        if ($data['EventName'] -eq 'APPCRASH') {
            $exception = $data['P7']
            $offset = $data['P8']
        } elseif ($data['EventName'] -match '^BEX(?:64)?$') {
            $exception = $data['P8']
            $offset = $data['P7']
        } else { continue }
    }
    [pscustomobject]@{
        eventId = $event.Id
        timeUtc = $event.TimeCreated.ToUniversalTime().ToString('o')
        application = $app
        module = if ($module -match '^[A-Za-z0-9_. -]{1,128}$') { $module } else { $null }
        exceptionCode = Format-EventHex $exception 8
        faultOffset = Format-EventHex $offset 16
        processId = $processId
    }
})

$registered = @(Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -eq 'LazyMind' })
$report = [ordered]@{
    collectedUtc = [DateTime]::UtcNow.ToString('o')
    eventWindowStartUtc = $from.ToUniversalTime().ToString('o')
    applicationEventLog = $logStatus
    crashes = @($failures | Sort-Object timeUtc)
    installRootPresent = Test-Path -LiteralPath $installRoot -PathType Container
    launcherPresent = Test-Path -LiteralPath (Join-Path $installRoot 'LazyMind.exe') -PathType Leaf
    uninstallerPresent = Test-Path -LiteralPath (Join-Path $installRoot 'Uninstall LazyMind.exe') -PathType Leaf
    uninstallRegistrationPresent = $registered.Count -gt 0
    displayVersions = @($registered.DisplayVersion | Where-Object { $_ -match '^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$' } | Sort-Object -Unique)
    nsisLog = Read-InstallerLog (Join-Path $dataRoot 'Logs\installer-nsis.log')
    maintenanceLog = Read-InstallerLog (Join-Path $dataRoot 'Logs\desktop\installer-maintenance.log') -Maintenance
}

$destination = [IO.Path]::GetFullPath($OutputPath)
New-Item -ItemType Directory -Path ([IO.Path]::GetDirectoryName($destination)) -Force | Out-Null
$report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $destination -Encoding utf8
