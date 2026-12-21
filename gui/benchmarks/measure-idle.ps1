# Sample the actual native app and its child processes, including WebView2.
param([Parameter(Mandatory=$true)][int]$AppProcessId, [ValidateRange(5,120)][int]$Seconds=15)
$ErrorActionPreference = 'Stop'
function Get-ProcessTreeSample {
    param([int]$Root)
    $records = @(Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId)
    $ids = [System.Collections.Generic.HashSet[int]]::new()
    [void]$ids.Add($Root)
    do {
        $size = $ids.Count
        foreach ($record in $records) {
            if ($ids.Contains([int]$record.ParentProcessId)) { [void]$ids.Add([int]$record.ProcessId) }
        }
    } while ($ids.Count -ne $size)
    $result = @{}
    foreach ($id in $ids) {
        $proc = Get-Process -Id $id -ErrorAction SilentlyContinue
        if ($null -ne $proc) { $result[[int]$id] = @{CPU=[double]$proc.CPU; Bytes=[long]$proc.WorkingSet64; Start=$proc.StartTime} }
    }
    if (!$result.ContainsKey($Root)) { throw 'Native app process not found' }
    return $result
}
$initial = Get-ProcessTreeSample -Root $AppProcessId
$watch = [System.Diagnostics.Stopwatch]::StartNew()
Start-Sleep -Seconds $Seconds
$final = Get-ProcessTreeSample -Root $AppProcessId
$watch.Stop()
$cpuSeconds = 0.0
foreach ($id in $final.Keys) {
    if ($initial.ContainsKey($id) -and $initial[$id].Start -eq $final[$id].Start) {
        $cpuSeconds += [Math]::Max(0,$final[$id].CPU-$initial[$id].CPU)
    } else {
        throw 'Process tree changed; let the desktop settle and repeat the sample'
    }
}
foreach ($id in $initial.Keys) {
    if (!$final.ContainsKey($id)) { throw 'Process tree changed; repeat the sample' }
}
$ram = ($final.Values | ForEach-Object {$_.Bytes} | Measure-Object -Sum).Sum
[PSCustomObject]@{
    SampleSeconds = [Math]::Round($watch.Elapsed.TotalSeconds,2)
    Processes = $final.Count
    CPUPercentOfHost = [Math]::Round(100*$cpuSeconds/($watch.Elapsed.TotalSeconds*[Environment]::ProcessorCount),3)
    WorkingSetMiB = [Math]::Round($ram/1MB,2)
}
