<#
    Service check 0.25.0, part of SSTool.
    Credits to praiselilly, the creator of the service checker script (Services.ps1). It looks the same on purpose, the code is our own.

    It sends nothing and loads nothing. It only changes something when you choose [1] at the end.

    Run it as administrator:   powershell -ExecutionPolicy Bypass -File ServiceCheck.ps1
    Built from src\ServiceCheck by build.ps1, so change it there and not here.
#>
param([switch]$NoPause)

$ErrorActionPreference = 'Stop'

# The checks need the 64-bit Windows PowerShell that is part of Windows.
if ($PSVersionTable.PSVersion.Major -ne 5 -or -not [Environment]::Is64BitProcess) {
    $folder = if ([Environment]::Is64BitProcess) { 'System32' } else { 'Sysnative' }
    $right = "$env:windir\$folder\WindowsPowerShell\v1.0\powershell.exe"
    if (-not $PSCommandPath -or -not (Test-Path $right)) { Write-Host '  Please run this file in Windows PowerShell 5.1 (64-bit).' -ForegroundColor Red; exit 2 }
    $again = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    foreach ($entry in $PSBoundParameters.GetEnumerator()) {
        if ($entry.Value -is [switch]) { if ($entry.Value) { $again += "-$($entry.Key)" } } else { $again += "-$($entry.Key)", "$($entry.Value)" }
    }
    & $right @again
    exit $LASTEXITCODE
}

$live = -not [Console]::IsOutputRedirected
$off = New-Object Collections.ArrayList # what can be turned back on

# ---------------------------------------------------------------- Output

function Write-Heading([string]$text) { Write-Host "`n$text" -ForegroundColor Cyan }

function Write-Value([string]$name, $value, [string]$color = 'Yellow', [string]$space = '  ') {
    Write-Host "$space$name" -NoNewline -ForegroundColor White
    Write-Host " $value" -ForegroundColor $color
}

function Write-Found([string]$what, $time, [string]$more = '') { Write-Value "$what at:" ("$(Format-Time $time 'MM/dd HH:mm') $more".TrimEnd()) }
function Write-None([string]$what) { Write-Host "  $what - No records found" -ForegroundColor Green }

function Format-Time($time, [string]$format = 'yyyy-MM-dd HH:mm:ss') { ([DateTime]$time).ToString($format, [Globalization.CultureInfo]::InvariantCulture) }
function Limit([string]$text, [int]$length) { if ($text.Length -gt $length) { $text.Substring(0, $length - 3) + '...' } else { $text } }

# A part that fails is one line. It never stops the rest.
function Invoke-Part([string]$name, [scriptblock]$part) {
    try { & $part } catch { Write-Host "  ${name}: not checked, $($_.Exception.GetBaseException().Message)" -ForegroundColor Gray }
}

function Wait-Key {
    if ($NoPause -or [Console]::IsInputRedirected) { return }
    Write-Host "`nPress any key to close." -ForegroundColor Gray
    $null = [Console]::ReadKey($true)
}

# ---------------------------------------------------------------- Reading

function Test-Admin { (New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }

# Windows calls "nothing found" an error, every other error counts.
function Read-Events([string]$log, [string]$where, [int]$most = 1, $since = $null) {
    $time = if ($since) { " and TimeCreated[@SystemTime>='$(Format-Time $since.ToUniversalTime() 'yyyy-MM-ddTHH:mm:ss.000Z')']" }
    try { Get-WinEvent -LogName $log -FilterXPath "*[System[($where)$time]]" -MaxEvents $most -ErrorAction Stop }
    catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
}

function Get-EventData($entry) {
    $data = @{}
    foreach ($field in ([xml]$entry.ToXml()).Event.EventData.Data) { if ($field.Name) { $data[$field.Name] = "$($field.'#text')" } }
    $data
}

# With "fast startup" Windows only sleeps when it's shut down, so its own time is too old. The log has the real start.
function Get-BootTime {
    $time = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    try { $start = Read-Events 'System' "EventID=27 and Provider[@Name='Microsoft-Windows-Kernel-Boot']" 1 $time } catch { $start = $null }
    if ($start -and $start.TimeCreated -gt $time) { $start.TimeCreated } else { $time }
}

function Get-Setting([string]$path, [string]$name) { (Get-ItemProperty -LiteralPath "Registry::$path" -Name $name -ErrorAction SilentlyContinue).$name }

# Every account of this PC. The game can run on another one than this script.
function Get-People {
    Get-ChildItem 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' | Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-' } |
        ForEach-Object { [pscustomobject]@{ Sid = $_.PSChildName; Home = [string]$_.GetValue('ProfileImagePath') } } | Where-Object { $_.Home -and (Test-Path -LiteralPath $_.Home) }
}

# ---------------------------------------------------------------- Checks

# Name, name on the screen when Windows has none, how it starts on a normal PC, if it always runs.
$services = @(
    @('SysMain', 'SysMain', 'Automatic', $true), @('PcaSvc', 'Program Compatibility Assistant Service', 'Automatic', $true), @('DPS', 'Diagnostic Policy Service', 'Automatic', $true),
    @('EventLog', 'Windows Event Log', 'Automatic', $true), @('Schedule', 'Task Scheduler', 'Automatic', $true), @('Bam', 'Background Activity Moderator', '', $true),
    @('Dusmsvc', 'Data Usage', 'Automatic', $false), @('Appinfo', 'Application Information', 'Manual', $false), @('CDPSvc', 'Connected Devices Platform Service', 'Automatic', $false),
    @('DcomLaunch', 'DCOM Server Process Launcher', 'Automatic', $true), @('PlugPlay', 'Plug and Play', 'Manual', $true), @('wsearch', 'Windows Search', 'Automatic', $false),
    @('DiagTrack', 'Connected User Experiences and Telemetry', 'Automatic', $false)
)
# These run from the start of the PC to its end. The others start again in normal use.
$steady = 'SysMain', 'PcaSvc', 'DPS', 'EventLog', 'Schedule', 'DcomLaunch'

function Show-Services {
    $states = @{}
    $names = @($services | ForEach-Object { $_[0] })
    Get-CimInstance Win32_Service | Where-Object { $_.Name -in $names } | ForEach-Object { $states[$_.Name] = $_ }
    Get-CimInstance Win32_SystemDriver -Filter "Name='bam'" | ForEach-Object { $states['Bam'] = $_ }
    foreach ($service in $services) {
        $name, $display, $start, $always = $service
        $state = $states[$name]
        if (-not $state) { Write-Host ('  {0,-12} {1,-40} {2}' -f $name, 'Not Found', 'Stopped') -ForegroundColor Yellow; continue }
        if ($name -ne 'Bam' -and $state.DisplayName) { $display = $state.DisplayName }
        $text = '  {0,-12} {1,-40}' -f $name, (Limit $display 40)
        $disabled = $state.StartMode -eq 'Disabled'
        $one = @{ Name = $name; Display = $display; Start = $start }
        if ($state.State -ne 'Running') {
            # Windows starts some of them only when it needs them.
            if (-not $disabled -and -not $always) { Write-Host "$text Stopped (starts when needed)" -ForegroundColor Yellow; continue }
            Write-Host "$text $(if ($disabled) { 'Disabled' } else { 'Stopped' })" -ForegroundColor Red
            $null = $off.Add($one)
            continue
        }
        $time = if ($name -eq 'Bam') { 'Enabled' } else { 'N/A' }
        $warning = ''
        if ($state.ProcessId) {
            $process = Get-Process -Id $state.ProcessId -ErrorAction SilentlyContinue
            $started = try { $process.StartTime } catch { $null }
            if ($started) {
                $time = Format-Time $started 'HH:mm:ss'
                if ($name -in $steady -and $started -gt $bootTime.AddMinutes(15)) { $warning = "RESTARTED $(Format-Time $started 'MM/dd')" }
            }
            $threads = @($process.Threads)
            $asleep = @($threads | Where-Object { "$($_.ThreadState)" -eq 'Wait' -and "$($_.WaitReason)" -eq 'Suspended' })
            if ($threads.Count -and $asleep.Count * 2 -ge $threads.Count) { $warning = 'SUSPENDED' }
        }
        if ($disabled) { $warning = "$warning DISABLED AFTER RESTART".Trim(); $null = $off.Add($one) }
        Write-Host $text -ForegroundColor Green -NoNewline
        Write-Host " | $time" -ForegroundColor Yellow -NoNewline
        Write-Host $(if ($warning) { " | $warning" }) -ForegroundColor Red
    }
}

$policies = 'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows'

function Show-Setting([string]$name, [string[]]$paths, [string]$value, [int[]]$bad, $to, [string]$badText, [string]$goodText) {
    $wrong = @($paths | Where-Object { $now = Get-Setting $_ $value; $null -ne $now -and $now -in $bad })
    if (-not $wrong.Count) { Write-Value "${name}:" $goodText 'Green'; return }
    Write-Value "${name}:" $badText 'Red'
    foreach ($path in $wrong) { $null = $off.Add(@{ Name = $name; Path = $path; Value = $value; To = $to }) }
}

function Show-Registry {
    $users = @($people | ForEach-Object { "HKEY_USERS\$($_.Sid)\Software" })
    Show-Setting 'CMD' @($users | ForEach-Object { "$_\Policies\Microsoft\Windows\System" }) 'DisableCMD' (1, 2) $null 'Disabled' 'Available'
    Show-Setting 'PowerShell Logging' "$policies\PowerShell\ScriptBlockLogging" 'EnableScriptBlockLogging' 0 1 'Disabled' 'Enabled'
    Show-Setting 'Activities Cache' "$policies\System" 'EnableActivityFeed' 0 1 'Disabled' 'Enabled'
    Show-Setting 'Prefetch Enabled' 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' 'EnablePrefetcher' (0, 2) 3 'Disabled' 'Enabled'
    Show-Setting 'UserAssist' @($users | ForEach-Object { "$_\Microsoft\Windows\CurrentVersion\Explorer\Advanced" }) 'Start_TrackProgs' 0 1 'Disabled' 'Enabled'
    Invoke-Part 'Hosts File' {
        $file = "$env:windir\System32\drivers\etc\hosts"
        $lines = @(if (Test-Path -LiteralPath $file) { Get-Content -LiteralPath $file | ForEach-Object { ($_ -split '#')[0].Trim() -replace '\s+', ' ' } | Where-Object { $_ -and $_ -notmatch '^(127\.0\.0\.1|::1) localhost$' -and $_ -notmatch '\.docker\.internal$' } })
        if (-not $lines.Count) { Write-Value 'Hosts File:' 'Not modified' 'Green'; return }
        Write-Value 'Hosts File:' 'Modified' 'Red'
        $lines | Select-Object -First 5 | ForEach-Object { Write-Host "    $_" -ForegroundColor White }
        if ($lines.Count -gt 5) { Write-Host "    and $($lines.Count - 5) more" -ForegroundColor Gray }
    }
}

function Show-Event([string]$log, [string]$where, [string]$what) {
    Invoke-Part $what { $found = Read-Events $log $where; if ($found) { Write-Found $what $found.TimeCreated } else { Write-None $what } }
}

function Show-Events {
    Show-Event 'Application' 'EventID=3079' 'USN Journal cleared'
    Invoke-Part 'Event Logs cleared' {
        # The security log keeps its own line about that.
        $found = @(Read-Events 'System' 'EventID=104') + @(Read-Events 'Security' 'EventID=1102') | Sort-Object TimeCreated -Descending | Select-Object -First 1
        if ($found) { Write-Found "Event Logs cleared (ID: $($found.Id))" $found.TimeCreated } else { Write-None 'Event Logs cleared' }
    }
    Show-Event 'System' 'EventID=1074' 'Last PC Shutdown'
    Invoke-Part 'System time changed' {
        # Windows corrects the clock itself all the time. Only another program or a person counts.
        $found = Read-Events 'Security' 'EventID=4616' 500 | Where-Object { $by = (Get-EventData $_).ProcessName; $by -and $by -notmatch '\\svchost\.exe$' } | Select-Object -First 1
        if ($found) { Write-Found 'System time changed' $found.TimeCreated "by $(((Get-EventData $found).ProcessName -split '\\')[-1])" } else { Write-None 'System time changed' }
    }
    Show-Event 'System' 'EventID=6005' 'Event Log Service started'
    Invoke-Part 'Device changes' {
        $found = try { Read-Events 'Microsoft-Windows-Kernel-PnP/Configuration' 'EventID=400' } catch { $null }
        if ($found) { Write-Found 'Device configuration changed' $found.TimeCreated; return }
        $found = Read-Events 'System' 'EventID=225'
        if ($found) { Write-Found 'Device removed' $found.TimeCreated } else { Write-None 'Device changes' }
    }

    # Ours. These only count since the PC was turned on.
    Invoke-Part 'Service settings changed' {
        $names = @($services | ForEach-Object { $_[0] })
        $found = @(Read-Events 'System' "EventID=7040 and Provider[@Name='Service Control Manager']" 500 $bootTime | ForEach-Object { [pscustomobject]@{ Time = $_.TimeCreated; Name = (Get-EventData $_).param4 } } | Where-Object { $_.Name -in $names })
        if ($found.Count) { Write-Found 'Service settings changed' $found[0].Time "($(@($found.Name | Select-Object -Unique) -join ', '))" } else { Write-None 'Service settings changed' }
    }
    Invoke-Part 'USB disk removed' {
        $gone = $null; $image = $null
        # Windows writes down every disk that comes or goes. One that goes has no size.
        foreach ($entry in Read-Events 'Microsoft-Windows-Partition/Diagnostic' 'EventID=1006' 500 $bootTime) {
            $data = Get-EventData $entry
            $model = ("$($data.Manufacturer) $($data.Model)" -replace 'NULL', '' -replace '\s+', ' ').Trim()
            if (-not $gone -and $data.BusType -eq '7' -and $data.Capacity -eq '0') { $gone = @{ Time = $entry.TimeCreated; Model = $model } }
            if (-not $image -and $data.BusType -in '14', '15') { $image = @{ Time = $entry.TimeCreated; Model = $model } }
        }
        if ($gone) { Write-Found 'USB disk removed' $gone.Time $gone.Model } else { Write-None 'USB disk removed' }
        if ($image) { Write-Found 'Disk image used' $image.Time } else { Write-None 'Disk image used' }
    }
}

function Show-Journals {
    foreach ($drive in $drives | Where-Object { $_.DriveType -eq 3 -and $_.FileSystem -eq 'NTFS' }) {
        Invoke-Part $drive.DeviceID {
            # Its number is the time it was made. The words around it are in the language of Windows, so only the number counts.
            $id = [regex]::Match((fsutil usn queryjournal $drive.DeviceID | Out-String), '0x([0-9a-fA-F]{16})').Groups[1].Value
            if (-not $id) {
                if ($drive.DeviceID -eq $env:SystemDrive) { Write-Value $drive.DeviceID 'Deleted' 'Red' } else { Write-Value $drive.DeviceID 'None' 'Yellow' }
                return
            }
            $made = [DateTime]::FromFileTime([Convert]::ToInt64($id, 16))
            if ($made -gt $bootTime) { Write-Value $drive.DeviceID "Cleared, new since $(Format-Time $made)" 'Red' } else { Write-Value $drive.DeviceID "Since $(Format-Time $made)" 'Green' }
        }
    }
}

function Show-Odd([string]$what, $files, [string]$why) {
    if (-not $files.Count) { Write-Host "  ${what}: None" -ForegroundColor Green; return }
    Write-Host "  ${what}: $($files.Count) found" -ForegroundColor Yellow
    foreach ($file in $files) { Write-Host "    $($file.Name)" -ForegroundColor White; $suspicious[$file.Name] = $why }
}

function Show-Prefetch {
    $folder = "$env:windir\Prefetch"
    if (-not (Test-Path -LiteralPath $folder)) { Write-Host "  Couldn't find the prefetch folder" -ForegroundColor Red; return }
    $files = @(Get-ChildItem -LiteralPath $folder -Filter *.pf -Force -ErrorAction Stop)
    if (-not $files.Count) { Write-Host '  No prefetch files found. Check the folder.' -ForegroundColor Yellow; return }
    $suspicious = @{}
    Show-Odd 'Hidden Files' @($files | Where-Object { $_.Attributes -band [IO.FileAttributes]::Hidden }) 'Hidden file'
    Show-Odd 'Read-Only Files' @($files | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReadOnly }) 'Read-only file'
    # Only files of the same size can be the same.
    $same = @($files | Group-Object Length | Where-Object Count -gt 1 | ForEach-Object { $_.Group } | Get-FileHash -Algorithm SHA256 -ErrorAction SilentlyContinue | Group-Object Hash | Where-Object Count -gt 1)
    if ($same.Count) {
        Write-Host "  Duplicate Files: $($same.Count) sets found" -ForegroundColor Yellow
        foreach ($set in $same) {
            $names = @($set.Group | ForEach-Object { Split-Path $_.Path -Leaf })
            Write-Host "    Duplicate set: $($names -join ', ')" -ForegroundColor White
            foreach ($name in $names) { if (-not $suspicious[$name]) { $suspicious[$name] = 'Duplicate file' } }
        }
    }
    else { Write-Host '  Duplicates: None' -ForegroundColor Green }

    $newest = ($files | Measure-Object LastWriteTime -Maximum).Maximum
    $stopped = $newest -lt $bootTime -and ((Get-Date) - $bootTime).TotalMinutes -gt 30
    Write-Value 'Newest File:' "$(Format-Time $newest)$(if ($stopped) { ', nothing since boot' })" $(if ($stopped) { 'Red' } else { 'Green' })
    Invoke-Part 'Folder Access' {
        $denied = @((Get-Acl -LiteralPath $folder).Access | Where-Object { "$($_.AccessControlType)" -eq 'Deny' })
        if ($denied.Count) { Write-Value 'Folder Access:' "Blocked for $($denied[0].IdentityReference)" 'Red' } else { Write-Value 'Folder Access:' 'Normal' 'Green' }
    }

    if ($suspicious.Count) {
        Write-Host "`n  SUSPICIOUS FILES FOUND: $($suspicious.Count)/$($files.Count)" -ForegroundColor Yellow
        foreach ($entry in $suspicious.GetEnumerator() | Sort-Object Key) { Write-Host "    $($entry.Key) : $($entry.Value)" -ForegroundColor White }
    }
    elseif ($files.Count -lt 30) { Write-Host "`n  Only $($files.Count) files, the folder was cleaned" -ForegroundColor Yellow }
    else { Write-Host "`n  Prefetch integrity: Clean ($($files.Count) files checked)" -ForegroundColor Green }
}

function Show-RecycleBin {
    $changed = $null; $emptied = $null; $items = @()
    foreach ($drive in $drives | Where-Object DriveType -eq 3) {
        foreach ($person in $people) {
            $bin = "$($drive.DeviceID)\`$Recycle.Bin\$($person.Sid)"
            if (-not (Test-Path -LiteralPath $bin)) { continue }
            # Notes without their file stay behind when the bin is emptied. They aren't in it any more.
            try { $here = @(Get-ChildItem -LiteralPath $bin -Filter '$I*' -Force -ErrorAction Stop | Where-Object { Test-Path -LiteralPath "$bin\`$R$($_.Name.Substring(2))" }) } catch [UnauthorizedAccessException] { continue }
            $time = (Get-Item -LiteralPath $bin -Force).LastWriteTime
            $last = ($here | Measure-Object LastWriteTime -Maximum).Maximum
            $items += $here
            if (-not $changed -or $time -gt $changed) { $changed = $time }
            # The folder changes when something goes in or out. Later than the last thing in it means something went out.
            if ($time -ge $bootTime -and (-not $last -or $time -gt $last.AddSeconds(10)) -and (-not $emptied -or $time -gt $emptied)) { $emptied = $time }
        }
    }
    if ($changed) { Write-Value 'Last Modified:' (Format-Time $changed) }
    if ($items.Count) {
        $latest = $items | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        Write-Value 'Total Items:' $items.Count
        # The small file next to each deleted one says where it was.
        $name = try { $bytes = [IO.File]::ReadAllBytes($latest.FullName); [Text.Encoding]::Unicode.GetString($bytes, $(if ($bytes[0] -eq 2) { 28 } else { 24 }), $bytes.Length - $(if ($bytes[0] -eq 2) { 28 } else { 24 })).Split("`0")[0] } catch { $latest.Name }
        Write-Value 'Latest Item:' $name 'Gray'
        Write-Value 'Deleted Since Boot:' @($items | Where-Object { $_.LastWriteTime -ge $bootTime }).Count
    }
    else { Write-Value 'Status:' 'Empty' 'Green' }
    if ($emptied) { Write-Value 'Emptied or Restored:' (Format-Time $emptied) }
}

function Show-History {
    $found = $false
    foreach ($person in $people) {
        $file = "$($person.Home)\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
        if (-not (Test-Path -LiteralPath $file -ErrorAction SilentlyContinue)) { continue }
        $file = Get-Item -LiteralPath $file -Force
        if ($found) { Write-Host '' }
        $found = $true
        Write-Value 'Last Modified:' (Format-Time $file.LastWriteTime) 'Yellow' '    '
        if ($file.Attributes -band ([IO.FileAttributes]::ReadOnly -bor [IO.FileAttributes]::Hidden)) { Write-Value 'Attributes:' $file.Attributes 'Yellow' '    ' } else { Write-Host '    Attributes: Normal' -ForegroundColor Green }
        Write-Value 'File Size:' "$([Math]::Round($file.Length / 1KB, 2)) KB" 'Yellow' '    '
    }
    if (-not $found) { Write-Host '    File not found' -ForegroundColor Yellow }
}

# ---------------------------------------------------------------- Turn back on

function Enable-One($one) {
    if ($one.Path) {
        if ($null -eq $one.To) { Remove-ItemProperty -LiteralPath "Registry::$($one.Path)" -Name $one.Value; return 'policy value removed' }
        Set-ItemProperty -LiteralPath "Registry::$($one.Path)" -Name $one.Value -Value $one.To -Type DWord
        return "$($one.Value) set to $($one.To)"
    }
    if ($one.Name -eq 'Bam') { Set-ItemProperty -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\bam' -Name Start -Value 1; return 'start type restored (reboot required)' }
    Set-Service -Name $one.Name -StartupType $one.Start
    Start-Service -Name $one.Name -WarningAction SilentlyContinue
    'enabled and started'
}

function Show-Fixes {
    $bad = @($off | Where-Object { -not $_.Path }); $settings = @($off | Where-Object { $_.Path } | ForEach-Object { $_.Name } | Select-Object -Unique)
    if (-not $off.Count) { Write-Host "`nNo disabled services or registry settings found." -ForegroundColor Green; return }
    Write-Heading 'FIX OPTIONS'
    if ($bad.Count) {
        Write-Host "  Disabled/stopped services ($($bad.Count)):" -ForegroundColor White
        foreach ($one in $bad) { Write-Host "    - $($one.Name) ($($one.Display))" -ForegroundColor Yellow }
    }
    if ($settings.Count) {
        Write-Host "  Disabled registry settings ($($settings.Count)):" -ForegroundColor White
        foreach ($name in $settings) { Write-Host "    - $name" -ForegroundColor Yellow }
    }
    if ($NoPause) { return }
    Write-Host ''
    Write-Host '  [1] Enable disabled services or registry' -ForegroundColor White
    Write-Host '  [2] Exit without changing anything' -ForegroundColor White
    if ((Read-Host "`nSelect an option").Trim() -ne '1') { $script:leave = $true; return }
    Write-Heading 'Enabling...'
    foreach ($one in $off) {
        try { Write-Host "  [OK] $($one.Name): $(Enable-One $one)" -ForegroundColor Green }
        catch { Write-Host "  [FAIL] $($one.Name): $($_.Exception.GetBaseException().Message)" -ForegroundColor Red }
    }
    Write-Host "`nDone. Make sure to restart your PC." -ForegroundColor Cyan
}

# ---------------------------------------------------------------- Start

if ($live) { [Console]::Title = 'Service Check' }
if (-not (Test-Admin)) {
    Write-Host "`n==================================================" -ForegroundColor Red
    Write-Host '         ADMINISTRATOR PRIVILEGES REQUIRED         ' -ForegroundColor Red
    Write-Host '      Please run this script as Administrator!     ' -ForegroundColor Red
    Write-Host '==================================================' -ForegroundColor Red
    Wait-Key
    exit
}

$code = 0
$leave = $false
try {
    Write-Host 'System Check' -ForegroundColor Cyan
    $credit = 'Credits to praiselilly'
    if ($live -and $Host.UI.SupportsVirtualTerminal) { $credit = "$([char]27)[4m$credit$([char]27)[24m" }
    Write-Host $credit -ForegroundColor Gray
    Write-Host ''

    $bootTime = Get-BootTime
    $uptime = (Get-Date) - $bootTime
    Write-Host 'SYSTEM BOOT TIME' -ForegroundColor Cyan
    Write-Host "  Last Boot: $(Format-Time $bootTime)" -ForegroundColor White
    Write-Host ('  Uptime: {0} days, {1:D2}:{2:D2}:{3:D2}' -f $uptime.Days, $uptime.Hours, $uptime.Minutes, $uptime.Seconds) -ForegroundColor White

    $people = @(Get-People)
    $drives = @(Get-CimInstance Win32_LogicalDisk | Where-Object { $_.DriveType -ne 5 })
    Write-Heading 'CONNECTED DRIVES'
    foreach ($drive in $drives) { Write-Host "  $($drive.DeviceID) $($drive.FileSystem)" -ForegroundColor Green }

    Write-Heading 'SERVICE STATUS'
    Invoke-Part 'Services' { Show-Services }
    Write-Heading 'REGISTRY'
    Invoke-Part 'Registry' { Show-Registry }
    Write-Heading 'EVENT LOGS'
    Show-Events
    Write-Heading 'USN JOURNAL'
    Show-Journals
    Write-Heading 'PREFETCH INTEGRITY'
    Invoke-Part 'Prefetch' { Show-Prefetch }
    Write-Heading 'RECYCLE BIN'
    Invoke-Part 'Recycle bin' { Show-RecycleBin }
    Write-Heading '  Console Host History:'
    Invoke-Part 'History' { Show-History }
    Show-Fixes
}
catch { $code = 1; Write-Host "`n$($_.Exception.Message)" -ForegroundColor Red }
if (-not $leave) { Wait-Key }
exit $code
