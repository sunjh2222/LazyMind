param(
    [Parameter(Mandatory)] [string]$Executable,
    [Parameter(Mandatory)] [string]$Report,
    [ValidateRange(10,300)] [int]$Seconds = 70
)

$ErrorActionPreference = 'Stop'
$WarningPreference = 'Stop'
if (-not $IsWindows) { throw 'Run this probe with PowerShell 7 on Windows' }
$exe = (Resolve-Path -LiteralPath $Executable).Path
Add-Type -Path (Join-Path $PSScriptRoot 'ConsoleEvents.cs')
[ConsoleEvents]::InstalledPathPrefix = (Split-Path -Parent $exe).TrimEnd('\') + '\'
$reportData = [ordered]@{
    status = 'inconclusive'
    reason = 'probe_not_completed'
    session = [ConsoleEvents]::SessionId
    sessionState = [ConsoleEvents]::SessionState
    station = [ConsoleEvents]::Station
    threadDesktop = [ConsoleEvents]::ThreadDesktop
    inputDesktop = [ConsoleEvents]::InputDesktop
    runnerInteractive = [Environment]::UserInteractive
    probe = $null
    launch = $null
    processEvents = @()
    windowEvents = @()
}
$subscriptions = @{ Start = 'LazyMindDiagnosticStart'; Stop = 'LazyMindDiagnosticStop' }
$rootApp = $null
$appStartedUtc = $null

function Get-ProcessEvents {
    foreach ($entry in $subscriptions.GetEnumerator()) {
        foreach ($eventItem in @(Get-Event -SourceIdentifier $entry.Value -ErrorAction SilentlyContinue)) {
            $value = $eventItem.SourceEventArgs.NewEvent
            if ([int]$value.SessionID -ne $reportData.session) { continue }
            [pscustomobject]@{
                event = $entry.Key.ToLowerInvariant()
                timeUtc = [datetime]::FromFileTimeUtc([long]$value.TIME_CREATED).ToString('o')
                pid = [int]$value.ProcessID
                parentPid = [int]$value.ParentProcessID
                process = [string]$value.ProcessName
            }
        }
    }
}

function Get-ProcessTree([int]$Root, $Events) {
    $owned = [System.Collections.Generic.HashSet[int]]::new()
    $queue = [System.Collections.Generic.Queue[int]]::new()
    $byParent = @{}
    foreach ($entry in $Events | Where-Object event -eq start) {
        if (-not $byParent.ContainsKey($entry.parentPid)) {
            $byParent[$entry.parentPid] = [System.Collections.Generic.List[int]]::new()
        }
        $byParent[$entry.parentPid].Add($entry.pid)
    }
    $null = $owned.Add($Root)
    $queue.Enqueue($Root)
    while ($queue.Count -gt 0) {
        foreach ($child in $byParent[$queue.Dequeue()]) {
            if ($owned.Add($child)) { $queue.Enqueue($child) }
        }
    }
    return ,$owned
}
try {
    if ($reportData.session -le 0 -or $reportData.sessionState -ne 0 -or
        $reportData.station -ine 'WinSta0' -or $reportData.threadDesktop -ine 'Default' -or $reportData.inputDesktop -ine 'Default') {
        $reportData.reason = 'desktop_not_interactive'
        throw 'The runner has no active WinSta0/Default desktop'
    }

    $reportData.reason = 'process_trace_subscription_failed'
    foreach ($entry in $subscriptions.GetEnumerator()) {
        Register-CimIndicationEvent -Namespace 'root/cimv2' -ClassName "Win32_Process$($entry.Key)Trace" -SourceIdentifier $entry.Value | Out-Null
    }
    $reportData.reason = 'window_hook_failed'
    [ConsoleEvents]::Start()
    $reportData.reason = 'positive_control_not_observed'
    $controlStarted = [datetimeoffset]::UtcNow
    $control = [int][ConsoleEvents]::StartPositiveControl()
    Start-Sleep -Seconds 6
    $controlTrace = @(Get-ProcessEvents | Where-Object { [datetimeoffset]$_.timeUtc -ge $controlStarted } | Sort-Object timeUtc)
    $controlTree = Get-ProcessTree $control $controlTrace
    $controlProcess = @($controlTrace | Where-Object { $controlTree.Contains($_.pid) })
    $controlWindows = @([ConsoleEvents]::Snapshot() | Where-Object Probe)
    $probeHostInTree = [bool]($controlWindows | Where-Object { $_.Visible -and $controlTree.Contains([int]$_.Pid) })
    $reportData.probe = @{ pid = $control; processEvents = $controlProcess; windowEvents = $controlWindows; hostInTree = $probeHostInTree }
    $controlRoot = @($controlProcess | Where-Object pid -eq $control)
    if (-not ($controlRoot | Where-Object event -eq start) -or -not ($controlWindows | Where-Object Visible) -or
        -not ($controlWindows | Where-Object Event -in 'hide', 'destroy')) {
        throw 'The explicit visible-console control was not fully captured'
    }

    $reportData.reason = 'launch_or_collection_failed'
    $appStartedUtc = [datetimeoffset]::UtcNow
    $rootApp = Start-Process -FilePath $exe -WorkingDirectory (Split-Path -Parent $exe) -PassThru
    $reportData.launch = @{ pid = $rootApp.Id; timeUtc = $appStartedUtc.ToString('o'); observedForSeconds = $Seconds }
    Start-Sleep -Seconds $Seconds
    $trace = @(Get-ProcessEvents | Sort-Object timeUtc)
    $appTrace = @($trace | Where-Object { [datetimeoffset]$_.timeUtc -ge $appStartedUtc })
    $owned = Get-ProcessTree $rootApp.Id $appTrace
    $windows = @([ConsoleEvents]::Snapshot() | Where-Object {
        -not $_.Probe -and [datetimeoffset]$_.TimeUtc -ge $appStartedUtc -and
        ($owned.Contains([int]$_.Pid) -or $owned.Contains([int]$_.ClientPid) -or ($_.InstalledPathInTitle -and
            $_.Class -in 'ConsoleWindowClass', 'CASCADIA_HOSTING_WINDOW_CLASS'))
    })
    $associatedHosts = [System.Collections.Generic.HashSet[int]]::new()
    foreach ($window in $windows) { $null = $associatedHosts.Add([int]$window.Pid) }
    $names = @{}
    $names[$PID] = 'pwsh.exe'
    $parents = @{}
    foreach ($entry in $appTrace | Where-Object event -eq start) {
        $names[$entry.pid] = $entry.process
        $parents[$entry.pid] = $entry.parentPid
    }
    $reportData.processEvents = @($appTrace | Where-Object { $owned.Contains($_.pid) -or $associatedHosts.Contains($_.pid) } |
        Select-Object *, @{Name = 'parentProcess'; Expression = { $names[$_.parentPid] }})
    $reportData.windowEvents = @($windows | Select-Object *,
        @{Name = 'attribution'; Expression = {
            if ($owned.Contains([int]$_.ClientPid)) { 'console-client' }
            elseif ($owned.Contains([int]$_.Pid)) { 'process-tree' }
            else { 'installed-path-in-console-title' }
        }},
        @{Name = 'clientProcess'; Expression = { $names[[int]$_.ClientPid] }},
        @{Name = 'process'; Expression = { $names[[int]$_.Pid] }},
        @{Name = 'parentPid'; Expression = { $parents[[int]$_.Pid] }},
        @{Name = 'parentProcess'; Expression = { if ($parents.ContainsKey([int]$_.Pid)) { $names[$parents[[int]$_.Pid]] } }})
    if (-not ($appTrace | Where-Object { $_.event -eq 'start' -and $_.pid -eq $rootApp.Id })) {
        $reportData.reason = 'public_launcher_start_not_observed'
        throw 'The event stream missed the LazyMind launcher start'
    }
    if (-not ($appTrace | Where-Object { $_.event -eq 'start' -and $owned.Contains($_.pid) -and $_.process -ieq 'LazyMindApp.exe' })) {
        $reportData.reason = 'electron_start_not_observed'
        throw 'The event stream missed the packaged Electron start'
    }
    $reportData.status = 'captured'
    $reportData.reason = $null
    $rootApp.Refresh()
    if ($rootApp.HasExited) { $reportData.launch.exitCode = $rootApp.ExitCode }
}
finally {
    [ConsoleEvents]::Stop()
    foreach ($source in $subscriptions.Values) {
        Unregister-Event -SourceIdentifier $source -ErrorAction SilentlyContinue
        Remove-Event -SourceIdentifier $source -ErrorAction SilentlyContinue
    }
    $reportData | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $Report -Encoding utf8
    if ($null -ne $rootApp -and -not $rootApp.HasExited) {
        & (Join-Path $env:SystemRoot 'System32/taskkill.exe') /T /F /PID $rootApp.Id | Out-Null
    }
}
