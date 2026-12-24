
<#
.SYNOPSIS
    RBW Service Checker - made by Joel, for Ranked Bedwars ScreenShare Management.

.DESCRIPTION
    Shows whether the Windows services that forensic tools rely on are running, looks for
    signs that they were stopped, disabled or restarted, and can set them back to normal.

    Evidence first: the tool only reads until a screensharer clicks an enable button, and
    the original state is always saved to disk before anything is changed.
    It never stops, disables or deletes a service, never clears a log and never uploads data.

.NOTES
    Windows 10/11, Windows PowerShell 5.1. No external modules.

    KEEP THE FIRST LINE OF THIS FILE EMPTY. The file is saved as UTF-8 with BOM. With
    "irm <url> | iex" the BOM arrives as a character glued to the first line; the empty line
    absorbs it, so the rest of the script is not affected.
#>

#region Configuration ---------------------------------------------------------------------

$script:ToolVersion = '1.0.0'
$script:AppTitle    = 'RBW Service Checker {0} by Joel' -f [char]0x2014

# A service that started more than this many minutes after boot counts as "Restarted after
# boot". Delayed services normally start a few minutes after boot, so do not set it too low.
$script:RestartThresholdMinutes = 10

# Event logs are searched since the last boot or this many days back, whichever is longer.
$script:EventLookbackDays = 7

# The services to check. To add or remove one, edit this list only.
#   DefaultStart : Automatic, AutomaticDelayed, Manual or System (System = kernel driver)
#   AlsoNormal   : other start types that are normal on some Windows builds
#   Label        : a few plain words, shown in the simple view
#   InArticle8   : $true when Article 8 (Disabled Services) of the SS Charter names it
$script:ServiceCatalog = @(
    [pscustomobject]@{ Name = 'SysMain';   DefaultStart = 'Automatic';        AlsoNormal = @(); InArticle8 = $true
        Label = 'Program launch history'
        Why = 'Prefetch/Superfetch. Prefetch files show which programs ran, when and how often.' }
    [pscustomobject]@{ Name = 'PcaSvc';    DefaultStart = 'AutomaticDelayed'; AlsoNormal = @('Manual'); InArticle8 = $true
        Label = 'Program compatibility records'
        Why = 'Program Compatibility Assistant. Leaves traces of programs that were executed.' }
    [pscustomobject]@{ Name = 'DPS';       DefaultStart = 'Automatic';        AlsoNormal = @(); InArticle8 = $true
        Label = 'Windows diagnostics'
        Why = 'Diagnostic Policy Service. Hosts diagnostics, including SRUM app and network usage.' }
    [pscustomobject]@{ Name = 'EventLog';  DefaultStart = 'Automatic';        AlsoNormal = @(); InArticle8 = $true
        Label = 'Windows event log'
        Why = 'Windows Event Log. Without it there is no record of service changes or cleared logs.' }
    [pscustomobject]@{ Name = 'Appinfo';   DefaultStart = 'Manual';           AlsoNormal = @(); InArticle8 = $true
        Label = 'Admin permission prompts'
        Why = 'Application Information. Handles UAC prompts, so it is involved when programs run as admin.' }
    [pscustomobject]@{ Name = 'bam';       DefaultStart = 'System';           AlsoNormal = @(); InArticle8 = $true
        Label = 'Background app activity'
        Why = 'Background Activity Moderator driver. Records program paths and last run time per user.' }
    [pscustomobject]@{ Name = 'DusmSvc';   DefaultStart = 'Automatic';        AlsoNormal = @(); InArticle8 = $true
        Label = 'Network data usage'
        Why = 'Data Usage. Tracks network usage per application.' }
    [pscustomobject]@{ Name = 'WSearch';   DefaultStart = 'AutomaticDelayed'; AlsoNormal = @(); InArticle8 = $true
        Label = 'Windows search index'
        Why = 'Windows Search. The index can still list files that were moved or deleted.' }
    [pscustomobject]@{ Name = 'Schedule';  DefaultStart = 'Automatic';        AlsoNormal = @(); InArticle8 = $true
        Label = 'Scheduled tasks'
        Why = 'Task Scheduler. Runs scheduled tasks, which can be used to start or clean up cheats.' }

    # Extra checks: useful, but the charter does not name them. Shown in blue.
    [pscustomobject]@{ Name = 'DiagTrack'; DefaultStart = 'Automatic';        AlsoNormal = @(); InArticle8 = $false
        Label = 'Windows usage data'
        Why = 'Connected User Experiences and Telemetry. Diagnostic data can hold program traces.' }
    [pscustomobject]@{ Name = 'CDPSvc';    DefaultStart = 'AutomaticDelayed'; AlsoNormal = @(); InArticle8 = $false
        Label = 'Connected devices'
        Why = 'Connected Devices Platform. Related to the activity history in ActivitiesCache.db.' }
    [pscustomobject]@{ Name = 'Dnscache';  DefaultStart = 'Automatic';        AlsoNormal = @(); InArticle8 = $false
        Label = 'Website address cache'
        Why = 'DNS Client. The cache shows recently contacted domains; a restart empties it.' }
)

# Everything the tool remembers while it runs.
$script:Session = @{
    StartedAt     = Get-Date
    ReportRoot    = [Environment]::GetFolderPath('Desktop')
    Current       = $null    # latest scan
    Original      = $null    # scan taken right before the first change
    Changes       = @()      # every change the tool made or tried to make
    Reports       = @()      # every report that was saved
    UnsavedChange = $false   # changes were made that are not in an exported report yet
}
$script:UI = @{}

#endregion

#region Startup: elevation and banner -----------------------------------------------------

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-ScriptOrigin {
    # Returns the path of this script, or its full text when it was started with irm | iex.
    $scriptBlock = $MyInvocation.MyCommand.ScriptBlock
    $ast = $scriptBlock.Ast
    while ($ast.Parent) { $ast = $ast.Parent }
    [pscustomobject]@{
        Path = $scriptBlock.File
        Text = $ast.Extent.Text.TrimStart([char]0xFEFF)
    }
}

function Start-ElevatedCopy {
    # Relaunches the tool as administrator. ExecutionPolicy is set for that one process only.
    $origin = Get-ScriptOrigin
    $path = $origin.Path
    $isTemporary = -not $path
    if ($isTemporary) {
        $fileName = 'RBWServiceChecker_{0}.ps1' -f [guid]::NewGuid().ToString('N')
        $path = Join-Path ([IO.Path]::GetTempPath()) $fileName
        [IO.File]::WriteAllText($path, $origin.Text, (New-Object Text.UTF8Encoding($true)))
    }

    $systemFolder = 'System32'
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        $systemFolder = 'Sysnative'
    }
    $powershell = Join-Path $env:windir "$systemFolder\WindowsPowerShell\v1.0\powershell.exe"
    $arguments = '-NoProfile -ExecutionPolicy Bypass -STA -File "{0}"' -f $path

    try {
        Start-Process -FilePath $powershell -ArgumentList $arguments -Verb RunAs -ErrorAction Stop
        Write-Host 'RBW Service Checker opens in a new administrator window.' -ForegroundColor Cyan
    }
    catch {
        if ($isTemporary) { Remove-Item -LiteralPath $path -ErrorAction SilentlyContinue }
        throw "Administrator rights are required and were not granted. $($_.Exception.Message)"
    }
}

function Remove-TemporaryCopy {
    # Removes only the temporary copy that Start-ElevatedCopy made of this script.
    $path = (Get-ScriptOrigin).Path
    if ($path -and (Split-Path $path -Leaf) -match '^RBWServiceChecker_[0-9a-f]{32}\.ps1$') {
        Remove-Item -LiteralPath $path -ErrorAction SilentlyContinue
    }
}

function Test-BlockCharacterSupport {
    param([string]$Sample)
    # The file must have been decoded correctly, the console must accept UTF-8, and the
    # old "Terminal" raster font must not be in use because it lacks these characters.
    if ($Sample.IndexOf([char]0x2588) -lt 0) { return $false }
    try {
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
        if ([Console]::OutputEncoding.CodePage -ne 65001) { return $false }
    }
    catch { return $false }

    $consoleKeys = 'HKCU:\Console', 'HKCU:\Console\%SystemRoot%_System32_WindowsPowerShell_v1.0_powershell.exe'
    foreach ($key in $consoleKeys) {
        $font = (Get-ItemProperty -Path $key -ErrorAction SilentlyContinue).FaceName
        if ($font -eq 'Terminal') { return $false }
    }
    return $true
}

function Show-Banner {
    $blockBanner = @'
         ██╗ ██████╗ ███████╗██╗
         ██║██╔═══██╗██╔════╝██║
         ██║██║   ██║█████╗  ██║
    ██   ██║██║   ██║██╔══╝  ██║
    ╚█████╔╝╚██████╔╝███████╗███████╗
     ╚════╝  ╚═════╝ ╚══════╝╚══════╝
'@
    $asciiBanner = @'
         ##|  ######|  #######| ##|
         ##| ##|   ##| ##|      ##|
         ##| ##|   ##| #####|   ##|
    ##   ##| ##|   ##| ##|      ##|
     #####|   ######|  #######| #######|
'@
    $supported = Test-BlockCharacterSupport -Sample $blockBanner
    $banner = if ($supported) { $blockBanner } else { $asciiBanner }
    $dash   = if ($supported) { [char]0x2014 } else { '-' }

    try { Clear-Host } catch { Write-Verbose 'This host has no console to clear.' }
    Write-Host ''
    Write-Host $banner -ForegroundColor Cyan
    Write-Host ''
    Write-Host "            RBW Service Checker $dash made by Joel" -ForegroundColor Cyan
    Write-Host '            Ranked Bedwars ScreenShare Management' -ForegroundColor Cyan
    Write-Host ''
}

#endregion

#region Formatting helpers ----------------------------------------------------------------

function Format-Timestamp {
    param($Value)
    if (-not $Value) { return '-' }
    ([datetime]$Value).ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
}

function ConvertTo-IsoTime {
    param($Value)
    if (-not $Value) { return $null }
    ([DateTimeOffset][datetime]$Value).ToString('yyyy-MM-ddTHH:mm:sszzz', [Globalization.CultureInfo]::InvariantCulture)
}

function Format-Duration {
    param($Value)
    if ($null -eq $Value) { return '-' }
    '{0}d {1:00}h {2:00}m' -f [int][Math]::Floor($Value.TotalDays), $Value.Hours, $Value.Minutes
}

function Format-StartType {
    param([string]$StartType)
    switch ($StartType) {
        'AutomaticDelayed' { 'Automatic (Delayed)' }
        ''                 { '-' }
        default            { $StartType }
    }
}

function Get-Win32Message {
    param([int]$Code)
    if ($Code -eq 5) { return 'Access denied (error 5)' }
    '{0} (error {1})' -f (New-Object ComponentModel.Win32Exception($Code)).Message.TrimEnd('.'), $Code
}

function Get-NativeErrorCode {
    # Finds the Win32 error code inside a nested exception; 0 when there is none.
    param([Exception]$Exception)
    while ($Exception) {
        if ($Exception -is [ComponentModel.Win32Exception]) { return $Exception.NativeErrorCode }
        $Exception = $Exception.InnerException
    }
    return 0
}

#endregion

#region Reading the system (read-only) ----------------------------------------------------

function Get-SystemInfo {
    $version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $caption = $os.Caption -replace '^Microsoft\s+', ''
        $bootTime = $os.LastBootUpTime
    }
    catch {
        # WMI can be broken or disabled. The performance counter also counts from boot.
        $caption = $version.ProductName
        $secondsUp = [Diagnostics.Stopwatch]::GetTimestamp() / [Diagnostics.Stopwatch]::Frequency
        $bootTime = (Get-Date).AddSeconds(-$secondsUp)
    }
    [pscustomobject]@{
        ComputerName = $env:COMPUTERNAME
        Windows      = '{0} {1} (build {2}.{3})' -f $caption, $version.DisplayVersion, $version.CurrentBuildNumber, $version.UBR
        BootTime     = $bootTime
        ScanTime     = Get-Date
        RunAs        = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        IsElevated   = Test-IsAdministrator
    }
}

function Get-ServiceProcessTable {
    # One WMI query for all services: name -> process id, exit code, process start time.
    $table = @{}
    try {
        $processStart = @{}
        foreach ($process in Get-CimInstance Win32_Process -Property ProcessId, CreationDate -ErrorAction Stop) {
            $processStart[[int]$process.ProcessId] = $process.CreationDate
        }
        $services = @(Get-CimInstance Win32_Service -Property Name, ProcessId, ExitCode -ErrorAction Stop)
        $services += @(Get-CimInstance Win32_SystemDriver -Property Name, ExitCode -ErrorAction Stop)
        $hostUse = $services | Where-Object { $_.ProcessId } | Group-Object ProcessId -AsHashTable -AsString

        foreach ($service in $services) {
            $processId = [int]$service.ProcessId
            $isRunning = $processId -gt 0
            $table[$service.Name] = [pscustomobject]@{
                ProcessId   = $processId
                ExitCode    = [int64]$service.ExitCode
                StartedAt   = if ($isRunning) { $processStart[$processId] } else { $null }
                SharedCount = if ($isRunning) { @($hostUse["$processId"]).Count } else { 0 }
            }
        }
    }
    catch {
        Write-Warning "Process details are unavailable: $($_.Exception.Message)"
    }
    return $table
}

function Get-StartType {
    # Combines the start type known to Windows with the "delayed" flag from the registry.
    param([string]$StartMode, $Registry)
    if ($StartMode -eq 'Automatic' -and $Registry.DelayedAutostart -eq 1) { return 'AutomaticDelayed' }
    return $StartMode
}

function Get-ControllerProperty {
    # PowerShell hides errors from .NET properties and returns nothing. Reading the property
    # through reflection keeps the error, which tells "missing" and "access denied" apart.
    param([System.ComponentModel.Component]$Controller, [string]$Property)
    $Controller.GetType().GetProperty($Property).GetValue($Controller)
}

function Get-ServiceState {
    param($Definition, [hashtable]$ProcessTable)

    $state = [pscustomobject]@{
        Name             = $Definition.Name
        Label            = $Definition.Label
        DisplayName      = $Definition.Name
        Status           = 'Missing'
        StartType        = ''
        DefaultStart     = $Definition.DefaultStart
        RegistryMismatch = $false
        IsDriver         = $Definition.DefaultStart -eq 'System'
        ProcessId        = 0
        SharedCount      = 0
        StartedAt        = $null
        Uptime           = $null
        ExitCode         = $null
        InArticle8       = $Definition.InArticle8
        Severity         = 'Red'    # Green, Orange or Red: the condition of the service
        Level            = 'Red'    # the color shown: Severity, or Blue for an extra check
        Findings         = @()
        Why              = $Definition.Why
    }

    $controller = New-Object System.ServiceProcess.ServiceController($Definition.Name)
    try {
        $state.Status = (Get-ControllerProperty $controller 'Status').ToString()
        $state.DisplayName = Get-ControllerProperty $controller 'DisplayName'
        $startMode = (Get-ControllerProperty $controller 'StartType').ToString()
    }
    catch {
        $code = Get-NativeErrorCode $_.Exception
        if ($code -ne 1060) {   # 1060 = the service does not exist
            $state.Status = if ($code -eq 5) { 'Access denied' } else { 'Unreadable' }
            $state.Findings = @(Get-Win32Message $code)
        }
        return $state
    }
    finally { $controller.Dispose() }

    $registry = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($Definition.Name)" -ErrorAction SilentlyContinue
    $state.StartType = Get-StartType -StartMode $startMode -Registry $registry

    # Windows caches the start type, so a direct registry edit shows up as a difference.
    $startValues = @{ 0 = 'Boot'; 1 = 'System'; 2 = 'Automatic'; 3 = 'Manual'; 4 = 'Disabled' }
    if ($null -ne $registry.Start) {
        $state.RegistryMismatch = $startValues[[int]$registry.Start] -ne $startMode
    }

    $process = $ProcessTable[$Definition.Name]
    if ($process) {
        $state.ProcessId = $process.ProcessId
        $state.SharedCount = $process.SharedCount
        $state.StartedAt = $process.StartedAt
        $state.ExitCode = $process.ExitCode
        if ($process.StartedAt) { $state.Uptime = (Get-Date) - $process.StartedAt }
    }
    return $state
}

function Test-StartTypeNormal {
    param($State, $Definition)
    # "Delayed" is only a detail of Automatic, so both count as Automatic here.
    $current = $State.StartType -replace 'Delayed$', ''
    $normal = @($Definition.DefaultStart) + @($Definition.AlsoNormal) | ForEach-Object { $_ -replace 'Delayed$', '' }
    $normal -contains $current
}

function Set-ServiceAssessment {
    # Decides the color of a service and explains why. Changes the object, not the system.
    param($State, $Definition, [datetime]$BootTime, [object[]]$Events = @())

    if ($State.Status -eq 'Missing') {
        $State.Level = 'Red'
        $State.Findings = @('Missing: removed, or not part of this Windows build')
        return
    }
    if ($State.Status -in 'Access denied', 'Unreadable') {
        $State.Level = 'Orange'
        return
    }

    $problems = @()    # red
    $warnings = @()    # orange
    $notes    = @()    # information only
    $isOnDemand = $State.StartType -eq 'Manual' -and (Test-StartTypeNormal $State $Definition)

    if ($State.StartType -eq 'Disabled') {
        $problems += 'Disabled'
    }
    elseif (-not (Test-StartTypeNormal $State $Definition)) {
        $warnings += 'Start type changed (default: {0})' -f (Format-StartType $Definition.DefaultStart)
    }

    if ($State.Status -ne 'Running') {
        $problems += $State.Status
        # Windows uses exit code 1077 for "never started since the last boot".
        if ($State.ExitCode -eq 1077) { $notes += 'not started since boot' }
        elseif ($null -ne $State.ExitCode) { $notes += 'did run since boot, then stopped (exit code {0})' -f $State.ExitCode }
        if ($isOnDemand) { $notes += 'on-demand service, can be idle normally' }
    }
    elseif ($State.StartedAt) {
        $delay = $State.StartedAt - $BootTime
        if ($delay.TotalMinutes -gt $script:RestartThresholdMinutes) {
            if ($isOnDemand) { $notes += 'started on demand {0} after boot, normal' -f (Format-Duration $delay) }
            else { $warnings += 'Restarted after boot ({0} later)' -f (Format-Duration $delay) }
        }
    }

    if ($State.RegistryMismatch) { $warnings += 'Registry start value was edited directly' }

    $ownEvents = @($Events | Where-Object { $_.Service -eq $State.Name })
    $lastTypeChange = $ownEvents | Where-Object { $_.EventId -eq 7040 } | Select-Object -First 1
    if ($lastTypeChange) { $warnings += 'Start type change logged {0}' -f (Format-Timestamp $lastTypeChange.Time) }
    $lastStop = $ownEvents | Where-Object { $_.EventId -eq 7036 -and $_.Event -eq 'Stopped' -and $_.Time -gt $BootTime } | Select-Object -First 1
    if ($lastStop -and -not $isOnDemand) { $warnings += 'Stop logged {0}' -f (Format-Timestamp $lastStop.Time) }

    if ($State.SharedCount -gt 1) { $notes += 'shares its process with {0} other service(s), start time is of that process' -f ($State.SharedCount - 1) }
    if ($State.IsDriver -and $State.Status -eq 'Running') { $notes += 'kernel driver, has no start time' }

    $State.Level = if ($problems) { 'Red' } elseif ($warnings) { 'Orange' } else { 'Green' }
    $State.Findings = @($problems + $warnings + $notes)
    if (-not $State.Findings) { $State.Findings = @('OK') }
}

function Set-DisplayLevel {
    # Extra checks are blue whatever their condition is, so nobody is banned for them by mistake.
    param($State)
    $State.Severity = $State.Level
    if (-not $State.InArticle8) {
        $State.Level = 'Blue'
        $State.Findings = @($State.Findings) + 'extra check, not in Article 8'
    }
}

#endregion

#region Event log evidence (read-only) ----------------------------------------------------

function Get-EventsSafely {
    # Get-WinEvent throws when there are no results; this separates "none" from "failed".
    param([hashtable]$Filter)
    try {
        [pscustomobject]@{ Events = @(Get-WinEvent -FilterHashtable $Filter -ErrorAction Stop); Error = $null }
    }
    catch {
        $message = if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $null } else { $_.Exception.Message }
        [pscustomobject]@{ Events = @(); Error = $message }
    }
}

function Resolve-AccountName {
    param($Sid)
    if (-not $Sid) { return 'Not recorded' }
    try { $name = $Sid.Translate([Security.Principal.NTAccount]).Value } catch { return "$Sid" }
    if ("$Sid" -eq 'S-1-5-18') { return "$name (Windows or a program running as SYSTEM)" }
    return $name
}

function New-Finding {
    param($Record, [string]$Service, [string]$EventName, [string]$Details, [string]$Actor)
    [pscustomobject]@{
        Time = $Record.TimeCreated; EventId = $Record.Id; Log = $Record.LogName
        Service = $Service; Event = $EventName; Details = $Details; Actor = $Actor
    }
}

function Get-EventDataTable {
    # Event fields by name. Works on every Windows display language.
    param([xml]$Xml)
    $data = @{}
    foreach ($node in $Xml.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']")) {
        $data[$node.GetAttribute('Name')] = $node.InnerText
    }
    return $data
}

function ConvertFrom-StateChangeEvent {
    # 7036. The binary field holds "<service name>/<state>" and is never translated.
    param($Record, [xml]$Xml, [hashtable]$DisplayNames)
    $data = Get-EventDataTable $Xml
    $service = $DisplayNames[$data['param1']]
    $eventName = $data['param2']

    $binary = $Xml.SelectSingleNode("//*[local-name()='Binary']")
    if ($binary -and $binary.InnerText.Length -ge 4) {
        $hex = $binary.InnerText
        $bytes = [byte[]]@(for ($i = 0; $i -lt $hex.Length - 1; $i += 2) { [Convert]::ToByte($hex.Substring($i, 2), 16) })
        $name, $code = [Text.Encoding]::Unicode.GetString($bytes).TrimEnd([char]0) -split '/', 2
        $service = $name
        if ($code -eq '1') { $eventName = 'Stopped' } elseif ($code -eq '4') { $eventName = 'Running' }
    }
    if ($script:ServiceCatalog.Name -contains $service) {
        New-Finding $Record $service $eventName "Service state changed: $($data['param2'])" 'Not recorded by Windows for this event'
    }
}

function ConvertFrom-StartTypeEvent {
    # 7040. The account is the one that made the change.
    param($Record, [xml]$Xml)
    $data = Get-EventDataTable $Xml
    if ($script:ServiceCatalog.Name -contains $data['param4']) {
        $details = 'From "{0}" to "{1}"' -f $data['param2'], $data['param3']
        New-Finding $Record $data['param4'] 'Start type changed' $details (Resolve-AccountName $Record.UserId)
    }
}

function ConvertFrom-ServiceInstallEvent {
    # 7045. Shown for every service, because a new driver or service is relevant by itself.
    param($Record, [xml]$Xml)
    $data = Get-EventDataTable $Xml
    New-Finding $Record $data['ServiceName'] 'New service installed' $data['ImagePath'] (Resolve-AccountName $Record.UserId)
}

function ConvertFrom-LogClearedEvent {
    # 104 (System log) and 1102 (Security log).
    param($Record, [xml]$Xml)
    $field = @{}
    foreach ($name in 'SubjectUserName', 'SubjectDomainName', 'Channel') {
        $node = $Xml.SelectSingleNode("//*[local-name()='$name']")
        $field[$name] = if ($node) { $node.InnerText } else { '' }
    }
    $channel = if ($field.Channel) { $field.Channel } else { $Record.LogName }
    $actor = ('{0}\{1}' -f $field.SubjectDomainName, $field.SubjectUserName).Trim('\')
    if (-not $actor) { $actor = Resolve-AccountName $Record.UserId }
    New-Finding $Record '(event log)' 'Log cleared' "Cleared log: $channel" $actor
}

function Get-TamperEvidence {
    param([datetime]$BootTime, [object[]]$States)

    $since = (Get-Date).AddDays(-$script:EventLookbackDays)
    if ($BootTime -lt $since) { $since = $BootTime }
    $remarks = @()

    $displayNames = @{}
    foreach ($state in $States) { $displayNames[$state.DisplayName] = $state.Name }

    $queries = @(
        @{ LogName = 'System';   ProviderName = 'Service Control Manager';     Id = 7036, 7040, 7045; StartTime = $since }
        @{ LogName = 'System';   ProviderName = 'Microsoft-Windows-Eventlog';  Id = 104;              StartTime = $since }
        @{ LogName = 'Security'; ProviderName = 'Microsoft-Windows-Eventlog';  Id = 1102;             StartTime = $since }
    )
    $records = @()
    foreach ($query in $queries) {
        $result = Get-EventsSafely $query
        $records += $result.Events
        if ($result.Error) { $remarks += '{0} log, event {1}: could not be read. {2}' -f $query.LogName, ($query.Id -join '/'), $result.Error }
    }

    $findings = foreach ($record in $records) {
        $xml = [xml]$record.ToXml()
        switch ($record.Id) {
            7036 { ConvertFrom-StateChangeEvent $record $xml $displayNames }
            7040 { ConvertFrom-StartTypeEvent $record $xml }
            7045 { ConvertFrom-ServiceInstallEvent $record $xml }
            { $_ -in 104, 1102 } { ConvertFrom-LogClearedEvent $record $xml }
        }
    }

    if (-not ($records | Where-Object { $_.Id -eq 7036 })) {
        $remarks += 'No 7036 (service stopped/started) events at all in this period. Some Windows builds do not log them, so this does not show that nothing was stopped.'
    }
    try {
        $oldest = (Get-WinEvent -LogName System -Oldest -MaxEvents 1 -ErrorAction Stop).TimeCreated
        if ($oldest -gt $since) { $remarks += 'The System log only goes back to {0}. Anything older is gone (log cleared, or full and overwritten).' -f (Format-Timestamp $oldest) }
    }
    catch { $remarks += 'The age of the System log could not be read.' }

    [pscustomobject]@{
        Since    = $since
        Findings = @($findings | Sort-Object Time -Descending)
        Remarks  = $remarks
    }
}

function Invoke-Scan {
    # Takes one complete, read-only snapshot.
    $system = Get-SystemInfo
    $processTable = Get-ServiceProcessTable
    $states = @(foreach ($definition in $script:ServiceCatalog) { Get-ServiceState $definition $processTable })
    $evidence = Get-TamperEvidence -BootTime $system.BootTime -States $states
    for ($i = 0; $i -lt $states.Count; $i++) {
        Set-ServiceAssessment $states[$i] $script:ServiceCatalog[$i] $system.BootTime $evidence.Findings
        Set-DisplayLevel $states[$i]
    }
    [pscustomobject]@{ System = $system; Services = $states; Evidence = $evidence }
}

#endregion

#region Terminal checklist ----------------------------------------------------------------

function Get-ChecklistSymbol {
    # Symbols for the terminal. Windows Terminal has real check marks; the font of the older
    # console does not, so that one gets the closest characters it can always draw.
    param([bool]$SupportsUnicode, [bool]$IsWindowsTerminal)
    if (-not $SupportsUnicode) { return @{ Green = '[OK]'; Orange = '[!] '; Red = '[X] ' } }
    if ($IsWindowsTerminal) { return @{ Green = [string][char]0x2713; Orange = '!'; Red = [string][char]0x2717 } }
    @{ Green = [string][char]0x221A; Orange = '!'; Red = [string][char]0x00D7 }
}

function Show-Checklist {
    # Prints one line per service. The symbol shows its condition, the color also marks extras.
    param($Scan)
    $supportsUnicode = Test-BlockCharacterSupport -Sample ([string][char]0x2588)
    $symbols = Get-ChecklistSymbol -SupportsUnicode $supportsUnicode -IsWindowsTerminal ([bool]$env:WT_SESSION)
    $colors = @{ Green = 'Green'; Orange = 'Yellow'; Red = 'Red'; Blue = 'Blue' }
    foreach ($s in $Scan.Services) {
        $line = '    {0} {1,-10} {2,-14} {3,-20}' -f $symbols[$s.Severity], $s.Name, $s.Status, (Format-StartType $s.StartType)
        Write-Host $line.TrimEnd() -ForegroundColor $colors[$s.Level]
    }
    Write-Host ''
    Write-Host "    Green  = enabled and running" -ForegroundColor $colors.Green
    Write-Host "    Red    = stopped, disabled or missing" -ForegroundColor $colors.Red
    Write-Host "    Yellow = running, but restarted or changed: check it" -ForegroundColor $colors.Orange
    Write-Host "    Blue   = extra check, not in Article 8 ($($symbols.Green.Trim()) on, $($symbols.Red.Trim()) off)" -ForegroundColor $colors.Blue
    Write-Host ''
    Write-Host '    Opening the window with all details...' -ForegroundColor Cyan
}

#endregion

#region Terminal animation ----------------------------------------------------------------

function Get-EyeFrame {
    # Draws one frame of the snake eye. Openness runs from 0 (closed) to 1 (wide open).
    param([double]$Openness, [bool]$SupportsUnicode)
    $halfWidth = 17
    $halfHeight = 5
    $lid, $iris, $white = if ($SupportsUnicode) { [char]0x2588, [char]0x2593, [char]0x2591 } else { '#', '%', '.' }

    foreach ($y in -$halfHeight..$halfHeight) {
        $line = New-Object Text.StringBuilder
        foreach ($x in -$halfWidth..$halfWidth) {
            $curve = 1 - [Math]::Pow($x / $halfWidth, 2)
            $lidHeight = $Openness * ($halfHeight + 0.4) * $curve
            $pupilWidth = 1.9 * (1 - [Math]::Pow($y / ($halfHeight + 0.2), 2))
            $irisDistance = [Math]::Sqrt([Math]::Pow($x / 9.5, 2) + [Math]::Pow($y / 5.2, 2))

            $character = if ([Math]::Abs($y) -gt [Math]::Max($lidHeight, 0.4)) { ' ' }
                elseif ([Math]::Abs($y) -gt $lidHeight - 1) { $lid }
                elseif ([Math]::Abs($x) -lt $pupilWidth) { ' ' }
                elseif ($irisDistance -lt 1) { $iris }
                else { $white }
            [void]$line.Append($character)
        }
        $line.ToString()
    }
}

function New-EyeAnimation {
    # Prepares the eye to the right of the checklist. Returns nothing when it does not fit.
    $left = 58
    $height = 11
    try {
        if ([Console]::IsOutputRedirected -or [Console]::WindowWidth -lt $left + 36 -or [Console]::WindowHeight -lt 25) { return }
        if ([Console]::CursorTop + $height -ge [Console]::BufferHeight) { return }
    }
    catch { return }    # this host has no real console

    $supportsUnicode = Test-BlockCharacterSupport -Sample ([string][char]0x2588)
    $frames = foreach ($openness in 0, 0.35, 0.7, 1) { , @(Get-EyeFrame $openness $supportsUnicode) }
    [pscustomobject]@{
        State    = [hashtable]::Synchronized(@{ Stop = $false; Blinks = 0; Left = $left; Top = [Console]::CursorTop; Frames = $frames })
        Runspace = $null
        Handle   = $null
    }
}

# Draws one frame and puts the cursor back. Also used by the background thread.
$script:DrawEyeFrame = {
    param($State, [int]$Index)
    $cursorLeft = [Console]::CursorLeft
    $cursorTop = [Console]::CursorTop
    $color = [Console]::ForegroundColor
    [Console]::ForegroundColor = 'Red'
    $row = $State.Top
    foreach ($line in $State.Frames[$Index]) {
        [Console]::SetCursorPosition($State.Left, $row++)
        [Console]::Write($line)
    }
    [Console]::ForegroundColor = $color
    [Console]::SetCursorPosition($cursorLeft, $cursorTop)
}

function Show-EyeOpening {
    # Opens the eye while the banner is on screen (about 1.5 seconds in total).
    param($Animation)
    if (-not $Animation) { Start-Sleep -Milliseconds 1500; return }
    [Console]::CursorVisible = $false
    foreach ($step in @(0, 500), @(1, 150), @(2, 150), @(3, 700)) {
        & $script:DrawEyeFrame $Animation.State $step[0]
        Start-Sleep -Milliseconds $step[1]
    }
}

function Start-EyeBlinking {
    # Blinks on a separate thread. Selecting text in a console pauses everything that writes
    # to it, and that must never freeze the window with the Enable buttons.
    param($Animation, [int]$LinesPrinted)
    if (-not $Animation) { return }
    # The text may have scrolled up, so find the eye again from the current line.
    $Animation.State.Top = [Console]::CursorTop - $LinesPrinted
    if ($Animation.State.Top -lt 0) { return }

    $Animation.Runspace = [PowerShell]::Create()
    [void]$Animation.Runspace.AddScript({
        param($State, [string]$DrawSource)
        $draw = [scriptblock]::Create($DrawSource)
        $width = [Console]::WindowWidth
        $random = New-Object Random
        while (-not $State.Stop) {
            $pause = $random.Next(20, 45)    # 2 to 4.5 seconds
            for ($i = 0; $i -lt $pause -and -not $State.Stop; $i++) { Start-Sleep -Milliseconds 100 }
            # After a resize the position is no longer right, so leave the text alone.
            if ($State.Stop -or [Console]::WindowWidth -ne $width) { break }
            foreach ($index in 2, 1, 0, 0, 1, 2, 3) {
                & $draw $State $index
                Start-Sleep -Milliseconds 45
            }
            $State.Blinks++
        }
    }).AddArgument($Animation.State).AddArgument($script:DrawEyeFrame.ToString())
    $Animation.Handle = $Animation.Runspace.BeginInvoke()
}

function Stop-EyeAnimation {
    param($Animation)
    if (-not $Animation) { return }
    $Animation.State.Stop = $true
    # Do not wait forever: the thread is stuck while text is selected in the console.
    if ($Animation.Handle -and $Animation.Handle.AsyncWaitHandle.WaitOne(1000)) { $Animation.Runspace.Dispose() }
    try { [Console]::CursorVisible = $true } catch { Write-Verbose 'This host has no cursor.' }
}

#endregion

#region Reports ---------------------------------------------------------------------------

function ConvertTo-ReportSnapshot {
    # Plain data with readable dates, ready for JSON.
    param($Scan)
    if (-not $Scan) { return $null }
    $services = foreach ($s in $Scan.Services) {
        [ordered]@{
            name = $s.Name; displayName = $s.DisplayName; level = $s.Level; severity = $s.Severity; inArticle8 = $s.InArticle8; status = $s.Status
            startType = $s.StartType; defaultStartType = $s.DefaultStart; processId = $s.ProcessId
            servicesInProcess = $s.SharedCount; startedAt = ConvertTo-IsoTime $s.StartedAt
            uptime = Format-Duration $s.Uptime; exitCode = $s.ExitCode; findings = @($s.Findings)
        }
    }
    $events = foreach ($e in $Scan.Evidence.Findings) {
        [ordered]@{
            time = ConvertTo-IsoTime $e.Time; eventId = $e.EventId; log = $e.Log; service = $e.Service
            event = $e.Event; details = $e.Details; changedBy = $e.Actor
        }
    }
    [ordered]@{
        computerName = $Scan.System.ComputerName; windows = $Scan.System.Windows; runAs = $Scan.System.RunAs
        elevated = $Scan.System.IsElevated; bootTime = ConvertTo-IsoTime $Scan.System.BootTime
        scanTime = ConvertTo-IsoTime $Scan.System.ScanTime; services = @($services)
        eventsSince = ConvertTo-IsoTime $Scan.Evidence.Since; events = @($events); eventRemarks = @($Scan.Evidence.Remarks)
    }
}

function Format-SnapshotText {
    param($Scan, [string]$Heading)
    $lines = @("== $Heading ==", '')
    $lines += 'PC:         ' + $Scan.System.ComputerName
    $lines += 'Windows:    ' + $Scan.System.Windows
    $lines += 'Boot time:  ' + (Format-Timestamp $Scan.System.BootTime)
    $lines += 'Scan time:  ' + (Format-Timestamp $Scan.System.ScanTime)
    $lines += ''
    $row = '{0,-7} {1,-10} {2,-13} {3,-20} {4,-20} {5,-12} {6}'
    $lines += $row -f 'LEVEL', 'SERVICE', 'STATUS', 'START TYPE', 'STARTED', 'UPTIME', 'FINDING'
    foreach ($s in $Scan.Services) {
        $lines += $row -f $s.Level.ToUpper(), $s.Name, $s.Status, (Format-StartType $s.StartType),
            (Format-Timestamp $s.StartedAt), (Format-Duration $s.Uptime), ($s.Findings -join '; ')
    }
    $lines += '', ('-- Event log since {0} --' -f (Format-Timestamp $Scan.Evidence.Since))
    if (-not $Scan.Evidence.Findings) { $lines += 'No relevant events found.' }
    foreach ($e in $Scan.Evidence.Findings) {
        $lines += '{0}  [{1}] {2}: {3}. {4}. By: {5}' -f (Format-Timestamp $e.Time), $e.EventId, $e.Service, $e.Event, $e.Details, $e.Actor
    }
    foreach ($remark in $Scan.Evidence.Remarks) { $lines += "Note: $remark" }
    $lines + ''
}

function Format-ChangeText {
    param([object[]]$Changes)
    if (-not $Changes) { return 'None. The tool only read information.' }
    foreach ($c in $Changes) {
        '{0}  {1}: {2}. Before: {3}. Result: {4}' -f (Format-Timestamp $c.Time), $c.Service, $c.Action, $c.Before, $c.Result
    }
}

function Save-Report {
    # Writes .json, .txt and .sha256 files. Throws when anything cannot be written.
    param([Parameter(Mandatory)]$Original, $Current, [object[]]$Changes = @(), [ValidateSet('PreChange', 'Report')][string]$Kind)

    $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss-fff')
    $folder = Join-Path $script:Session.ReportRoot ('RBW-SS_{0}_{1:yyyyMMdd-HHmmss}' -f $Original.System.ComputerName, $script:Session.StartedAt)
    New-Item -ItemType Directory -Path $folder -Force -ErrorAction Stop | Out-Null
    $basePath = Join-Path $folder "${Kind}_$stamp"
    $utcOffset = [DateTimeOffset]::Now.ToString('zzz', [Globalization.CultureInfo]::InvariantCulture)

    $changeData = foreach ($c in $Changes) {
        [ordered]@{ time = ConvertTo-IsoTime $c.Time; service = $c.Service; action = $c.Action; before = $c.Before; succeeded = $c.Succeeded; result = $c.Result }
    }
    $json = [ordered]@{
        tool = "RBW Service Checker $script:ToolVersion"; madeBy = 'Made by Joel'; reportKind = $Kind
        toolStarted = ConvertTo-IsoTime $script:Session.StartedAt; reportSaved = ConvertTo-IsoTime (Get-Date)
        originalState = ConvertTo-ReportSnapshot $Original
        changesByTool = @($changeData)
        stateAfterChanges = ConvertTo-ReportSnapshot $Current
    } | ConvertTo-Json -Depth 8
    [IO.File]::WriteAllText("$basePath.json", $json, (New-Object Text.UTF8Encoding($false)))
    $jsonHash = (Get-FileHash "$basePath.json" -Algorithm SHA256 -ErrorAction Stop).Hash

    $text = @(
        "RBW Service Checker $script:ToolVersion - $Kind", 'Made by Joel', 'Ranked Bedwars ScreenShare Management', ''
        "Tool started:  $(Format-Timestamp $script:Session.StartedAt)"
        "Report saved:  $(Format-Timestamp (Get-Date))"
        "All times are local time, UTC$utcOffset"
        "JSON SHA-256:  $jsonHash", ''
        'A stopped or restarted service is a lead, not proof. Compare the times with the'
        'freeze/SS request (Art. 92 Type I). Events after "Tool started" can come from this tool.', ''
    )
    $text += Format-SnapshotText $Original 'STATE BEFORE ANY CHANGE BY THIS TOOL'
    $text += '== CHANGES MADE BY THIS TOOL ==', ''
    $text += Format-ChangeText $Changes
    $text += ''
    if ($Current) { $text += Format-SnapshotText $Current 'STATE AFTER THE CHANGES' }
    [IO.File]::WriteAllLines("$basePath.txt", [string[]]$text, (New-Object Text.UTF8Encoding($true)))
    $textHash = (Get-FileHash "$basePath.txt" -Algorithm SHA256 -ErrorAction Stop).Hash

    $leaf = Split-Path $basePath -Leaf
    [IO.File]::WriteAllLines("$basePath.sha256", [string[]]@("$textHash  $leaf.txt", "$jsonHash  $leaf.json"))

    $report = [pscustomobject]@{ Kind = $Kind; Time = Get-Date; TextPath = "$basePath.txt"; TextHash = $textHash; JsonHash = $jsonHash }
    $script:Session.Reports += $report
    return $report
}

#endregion

#region Changing services (only after a click and confirmation) ---------------------------

function Test-NeedsRepair {
    param($State)
    if ($State.Status -in 'Missing', 'Access denied', 'Unreadable') { return $false }
    $definition = $script:ServiceCatalog | Where-Object { $_.Name -eq $State.Name }
    $State.Status -ne 'Running' -or $State.RegistryMismatch -or -not (Test-StartTypeNormal $State $definition)
}

function New-ChangeRecord {
    param($State, [string]$Action, [bool]$Succeeded, [string]$Result)
    [pscustomobject]@{
        Time = Get-Date; Service = $State.Name; Action = $Action; Succeeded = $Succeeded; Result = $Result
        Before = '{0}, {1}' -f $State.Status, (Format-StartType $State.StartType)
    }
}

function Restore-StartType {
    # sc.exe is used because Set-Service in PowerShell 5.1 knows no Delayed or System type.
    param($State)
    $scValue = @{ Automatic = 'auto'; AutomaticDelayed = 'delayed-auto'; Manual = 'demand'; System = 'system' }[$State.DefaultStart]
    $action = 'Set start type to {0}' -f (Format-StartType $State.DefaultStart)
    & "$env:windir\System32\sc.exe" config $State.Name start= $scValue | Out-Null
    $code = $LASTEXITCODE
    $result = if ($code -eq 0) { 'OK' } else { Get-Win32Message $code }
    New-ChangeRecord $State $action ($code -eq 0) $result
}

function Start-CheckedService {
    param($State)
    $controller = New-Object System.ServiceProcess.ServiceController($State.Name)
    try {
        $controller.Start()
        $controller.WaitForStatus('Running', [TimeSpan]::FromSeconds(20))
        New-ChangeRecord $State 'Start service' $true 'OK'
    }
    catch {
        $code = Get-NativeErrorCode $_.Exception
        $result = if ($code) { Get-Win32Message $code } else { $_.Exception.GetBaseException().Message }
        New-ChangeRecord $State 'Start service' $false $result
    }
    finally { $controller.Dispose() }
}

function Repair-ServiceState {
    # Restores one service: first the start type, then start it. Returns what was done.
    param($State)
    $definition = $script:ServiceCatalog | Where-Object { $_.Name -eq $State.Name }
    if ($State.RegistryMismatch -or -not (Test-StartTypeNormal $State $definition)) { Restore-StartType $State }
    if ($State.Status -ne 'Running') { Start-CheckedService $State }
}

#endregion

#region User interface --------------------------------------------------------------------

function Get-Theme {
    @{
        Back   = [Drawing.Color]::White;                   Panel      = [Drawing.Color]::White
        Line   = [Drawing.Color]::FromArgb(236, 238, 241); Select     = [Drawing.Color]::FromArgb(243, 245, 248)
        Text   = [Drawing.Color]::FromArgb(31, 41, 55);    Muted      = [Drawing.Color]::FromArgb(107, 114, 128)
        Accent = [Drawing.Color]::FromArgb(31, 41, 55);    AccentText = [Drawing.Color]::White
        Green  = [Drawing.Color]::FromArgb(21, 128, 61);   Orange     = [Drawing.Color]::FromArgb(180, 83, 9)
        Red    = [Drawing.Color]::FromArgb(200, 30, 30);   Blue       = [Drawing.Color]::FromArgb(37, 99, 235)
    }
}

function New-Label {
    param([string]$Text, $Color, [single]$Size = 9, [string]$Style = 'Regular')
    $label = New-Object Windows.Forms.Label
    $label.Text = $Text
    $label.ForeColor = $Color
    $label.Font = New-Object Drawing.Font('Segoe UI', $Size, [Drawing.FontStyle]$Style)
    $label.AutoSize = $true
    $label.UseMnemonic = $false
    return $label
}

function New-FlatButton {
    param([string]$Text, [int]$Width, $BackColor, [scriptblock]$OnClick)
    $button = New-Object Windows.Forms.Button
    $button.Text = $Text
    $button.Size = New-Object Drawing.Size($Width, 34)
    $button.Margin = New-Object Windows.Forms.Padding(0, 0, 8, 0)
    $button.FlatStyle = 'Flat'
    $button.FlatAppearance.BorderSize = 0
    $button.BackColor = $BackColor
    $button.ForeColor = if ($BackColor -eq $script:UI.Theme.Accent) { $script:UI.Theme.AccentText } else { $script:UI.Theme.Text }
    $button.Add_Click($OnClick)
    return $button
}

function New-DataGrid {
    # Columns: array of @(name, header, fill weight)
    param([object[]]$Columns, [bool]$MultiSelect)
    $theme = $script:UI.Theme
    $grid = New-Object Windows.Forms.DataGridView
    $grid.Dock = 'Fill'
    $grid.ReadOnly = $true
    $grid.MultiSelect = $MultiSelect
    $grid.SelectionMode = 'FullRowSelect'
    $grid.AllowUserToAddRows = $false
    $grid.AllowUserToDeleteRows = $false
    $grid.AllowUserToResizeRows = $false
    $grid.RowHeadersVisible = $false
    $grid.AutoSizeColumnsMode = 'Fill'
    $grid.BorderStyle = 'None'
    $grid.CellBorderStyle = 'SingleHorizontal'
    $grid.BackgroundColor = $theme.Panel
    $grid.GridColor = $theme.Line
    $grid.RowTemplate.Height = 26
    $grid.EnableHeadersVisualStyles = $false
    $grid.ColumnHeadersBorderStyle = 'None'
    $grid.ColumnHeadersHeightSizeMode = 'DisableResizing'
    $grid.ColumnHeadersHeight = 30
    $grid.ColumnHeadersDefaultCellStyle.BackColor = $theme.Line
    $grid.ColumnHeadersDefaultCellStyle.SelectionBackColor = $theme.Line
    $grid.ColumnHeadersDefaultCellStyle.ForeColor = $theme.Muted
    $grid.DefaultCellStyle.BackColor = $theme.Panel
    $grid.DefaultCellStyle.ForeColor = $theme.Text
    $grid.DefaultCellStyle.SelectionBackColor = $theme.Select
    $grid.DefaultCellStyle.SelectionForeColor = $theme.Text
    foreach ($column in $Columns) {
        $index = $grid.Columns.Add($column[0], $column[1])
        $grid.Columns[$index].FillWeight = $column[2]
        $grid.Columns[$index].SortMode = 'NotSortable'
    }
    return $grid
}

function New-HeaderPanel {
    $theme = $script:UI.Theme
    $panel = New-Object Windows.Forms.Panel
    $panel.Dock = 'Fill'

    $title = New-Label 'RBW Service Checker' $theme.Text 15 'Bold'
    $title.Location = New-Object Drawing.Point(0, 0)
    $script:UI.SystemLabel = New-Label '' $theme.Muted 9
    $script:UI.SystemLabel.Location = New-Object Drawing.Point(3, 34)
    $script:UI.SimpleLabel = New-Label '' $theme.Muted 10
    $script:UI.SimpleLabel.Location = New-Object Drawing.Point(2, 31)

    $script:UI.SummaryLabel = New-Label '' $theme.Text 10 'Bold'
    $script:UI.SummaryLabel.AutoSize = $false
    $script:UI.SummaryLabel.TextAlign = 'MiddleRight'
    $script:UI.SummaryLabel.Dock = 'Right'
    $script:UI.SummaryLabel.Width = 280

    $panel.Controls.AddRange(@($title, $script:UI.SimpleLabel, $script:UI.SystemLabel, $script:UI.SummaryLabel))
    return $panel
}

function New-ButtonPanel {
    $theme = $script:UI.Theme
    $panel = New-Object Windows.Forms.FlowLayoutPanel
    $panel.Dock = 'Fill'
    $panel.WrapContents = $false
    $panel.Padding = New-Object Windows.Forms.Padding(0, 8, 0, 0)
    $panel.Controls.Add((New-FlatButton 'Enable all' 100 $theme.Accent { Invoke-EnableAction $script:Session.Current.Services.Name }))
    $script:UI.EnableSelectedButton = New-FlatButton 'Enable selected' 120 $theme.Line { Invoke-EnableAction (Get-SelectedServiceName) }
    $panel.Controls.Add($script:UI.EnableSelectedButton)
    $panel.Controls.Add((New-FlatButton 'Refresh' 80 $theme.Line { Update-Scan }))
    $panel.Controls.Add((New-FlatButton 'Export report' 105 $theme.Line { Invoke-ExportAction }))
    $script:UI.ViewButton = New-FlatButton 'Details' 100 $theme.Line { Set-WindowView -Detailed (-not $script:UI.IsDetailed) }
    $panel.Controls.Add($script:UI.ViewButton)
    return $panel
}

function New-LowerPanel {
    # Two flat "tabs". They match the rest of the window better than a TabControl.
    $theme = $script:UI.Theme
    $panel = New-Object Windows.Forms.Panel
    $panel.Dock = 'Fill'

    $script:UI.EventGrid = New-DataGrid -MultiSelect $false -Columns @(
        @('Time', 'Time', 13), @('Service', 'Service', 14), @('Event', 'Event', 15), @('Details', 'Details', 38), @('Actor', 'Changed by', 20))

    $script:UI.ActivityBox = New-Object Windows.Forms.TextBox
    $script:UI.ActivityBox.Dock = 'Fill'
    $script:UI.ActivityBox.Multiline = $true
    $script:UI.ActivityBox.ReadOnly = $true
    $script:UI.ActivityBox.ScrollBars = 'Vertical'
    $script:UI.ActivityBox.BorderStyle = 'None'
    $script:UI.ActivityBox.BackColor = $theme.Panel
    $script:UI.ActivityBox.ForeColor = $theme.Text
    $script:UI.ActivityBox.Font = New-Object Drawing.Font('Consolas', 9)

    $script:UI.RemarkLabel = New-Label '' $theme.Orange 8.5
    $script:UI.RemarkLabel.AutoSize = $false
    $script:UI.RemarkLabel.Dock = 'Bottom'
    $script:UI.RemarkLabel.Height = 36

    $tabs = New-Object Windows.Forms.FlowLayoutPanel
    $tabs.Dock = 'Top'
    $tabs.Height = 38
    $script:UI.EventTab = New-FlatButton 'Event log' 200 $theme.Line { Show-LowerTab 'Events' }
    $script:UI.ActivityTab = New-FlatButton 'Changes and reports' 170 $theme.Back { Show-LowerTab 'Activity' }
    $tabs.Controls.AddRange(@($script:UI.EventTab, $script:UI.ActivityTab))

    # Controls that fill the remaining space must be added first.
    $panel.Controls.AddRange(@($script:UI.EventGrid, $script:UI.ActivityBox, $script:UI.RemarkLabel, $tabs))
    return $panel
}

function New-FooterPanel {
    $theme = $script:UI.Theme
    $panel = New-Object Windows.Forms.Panel
    $panel.Dock = 'Fill'
    $script:UI.StatusLabel = New-Label '' $theme.Muted 8.5
    $script:UI.StatusLabel.AutoSize = $false
    $script:UI.StatusLabel.AutoEllipsis = $true
    $script:UI.StatusLabel.Dock = 'Fill'
    $script:UI.StatusLabel.TextAlign = 'MiddleLeft'

    $folderLink = New-Object Windows.Forms.LinkLabel
    $folderLink.Text = 'Change report folder'
    $folderLink.LinkColor = $theme.Muted
    $folderLink.ActiveLinkColor = $theme.Text
    $folderLink.Dock = 'Right'
    $folderLink.Width = 150
    $folderLink.TextAlign = 'MiddleRight'
    $script:UI.FolderLink = $folderLink
    $folderLink.Add_LinkClicked({ [void](Select-ReportFolder) })

    $credit = New-Label 'Made by Joel' $theme.Muted 8.5
    $credit.AutoSize = $false
    $credit.Dock = 'Right'
    $credit.Width = 95
    $credit.TextAlign = 'MiddleRight'
    $panel.Controls.AddRange(@($script:UI.StatusLabel, $folderLink, $credit))
    return $panel
}

function New-MainWindow {
    $script:UI.Theme = Get-Theme
    $theme = $script:UI.Theme

    $form = New-Object Windows.Forms.Form
    $form.Text = $script:AppTitle
    $form.BackColor = $theme.Back
    $form.ForeColor = $theme.Text
    $form.Font = New-Object Drawing.Font('Segoe UI', 9)
    $form.StartPosition = 'CenterScreen'
    $script:UI.Form = $form

    $script:UI.ServiceGrid = New-DataGrid -MultiSelect $true -Columns @(
        @('Name', 'Service', 9), @('Label', '', 46), @('State', '', 28), @('DisplayName', 'Display name', 18), @('Status', 'Status', 9), @('StartType', 'Start type', 14),
        @('Started', 'Process started', 13), @('Uptime', 'Uptime', 9), @('Finding', 'Finding', 32), @('Action', '', 9))
    $script:UI.ServiceGrid.Columns['Action'].DefaultCellStyle.Alignment = 'MiddleCenter'
    $script:UI.ServiceGrid.Add_SelectionChanged({ Update-DetailLabel })
    $script:UI.ServiceGrid.Add_CellClick({ param($source, $cell) Invoke-RowAction $cell.RowIndex $cell.ColumnIndex })

    $script:UI.DetailLabel = New-Label '' $theme.Muted 9
    $script:UI.DetailLabel.AutoSize = $false
    $script:UI.DetailLabel.Dock = 'Fill'
    $script:UI.DetailLabel.TextAlign = 'MiddleLeft'

    $layout = New-Object Windows.Forms.TableLayoutPanel
    $script:UI.Layout = $layout
    $layout.Dock = 'Fill'
    $layout.Padding = New-Object Windows.Forms.Padding(14, 12, 14, 6)
    $layout.ColumnCount = 1
    $script:UI.LowerPanel = New-LowerPanel
    $sections = @(
        @('Absolute', 62, (New-HeaderPanel)), @('Absolute', 326, $script:UI.ServiceGrid), @('Absolute', 38, $script:UI.DetailLabel),
        @('Absolute', 54, (New-ButtonPanel)), @('Percent', 100, $script:UI.LowerPanel), @('Absolute', 26, (New-FooterPanel)))
    $layout.RowCount = $sections.Count
    for ($i = 0; $i -lt $sections.Count; $i++) {
        [void]$layout.RowStyles.Add((New-Object Windows.Forms.RowStyle($sections[$i][0], $sections[$i][1])))
        $layout.Controls.Add($sections[$i][2], 0, $i)
    }
    $form.Controls.Add($layout)

    Show-LowerTab 'Events'
    Set-WindowView -Detailed $false
    $form.Add_Shown({ Update-Scan $script:Session.Current })
    $form.Add_FormClosing({ param($source, $closing) Confirm-Close $closing })
    return $form
}

function Set-WindowView {
    # Simple view: exact name, plain words and Enable buttons. Detailed view: everything a screensharer needs.
    param([bool]$Detailed)
    $ui = $script:UI
    $ui.IsDetailed = $Detailed
    $ui.ViewButton.Text = if ($Detailed) { 'Simple view' } else { 'Details' }

    foreach ($column in $ui.ServiceGrid.Columns) {
        if ($column.Name -notin 'Name', 'Action') { $column.Visible = ($column.Name -in 'Label', 'State') -ne $Detailed }
    }
    $ui.ServiceGrid.Columns['Name'].FillWeight = if ($Detailed) { 9 } else { 24 }
    $ui.ServiceGrid.Columns['Action'].FillWeight = if ($Detailed) { 9 } else { 22 }
    $ui.ServiceGrid.ColumnHeadersVisible = $Detailed
    $ui.ServiceGrid.ClearSelection()
    foreach ($control in $ui.SystemLabel, $ui.SummaryLabel, $ui.DetailLabel, $ui.EnableSelectedButton, $ui.LowerPanel, $ui.FolderLink) {
        $control.Visible = $Detailed
    }
    $ui.SimpleLabel.Visible = -not $Detailed

    $rowsHeight = $script:ServiceCatalog.Count * $ui.ServiceGrid.RowTemplate.Height + 10
    $ui.Layout.RowStyles[1].Height = if ($Detailed) { $rowsHeight + $ui.ServiceGrid.ColumnHeadersHeight } else { $rowsHeight }
    $ui.Layout.RowStyles[2].Height = if ($Detailed) { 38 } else { 0 }

    $form = $ui.Form
    $area = [Windows.Forms.Screen]::FromControl($form).WorkingArea
    $width, $height = if ($Detailed) { 1080, 720 } else { 500, ($rowsHeight + 160) }
    $form.WindowState = 'Normal'
    $form.MaximizeBox = $Detailed
    $form.MinimumSize = New-Object Drawing.Size(0, 0)
    $form.ClientSize = New-Object Drawing.Size([Math]::Min($width, $area.Width - 20), [Math]::Min($height, $area.Height - 50))
    $form.MinimumSize = New-Object Drawing.Size([Math]::Min($form.Width, 1000), [Math]::Min($form.Height, 700))
    # Keep the whole window on the screen when it grows.
    $form.Left = [Math]::Max($area.Left, [Math]::Min($form.Left, $area.Right - $form.Width))
    $form.Top = [Math]::Max($area.Top, [Math]::Min($form.Top, $area.Bottom - $form.Height))
}

function Get-SimpleState {
    # One or two plain words for the simple view.
    param($State)
    $text = switch ($State.Severity) { 'Green' { 'On' } 'Orange' { 'On, check' } default { 'Off' } }
    if ($State.Status -in 'Missing', 'Access denied', 'Unreadable') { $text = $State.Status }
    if (-not $State.InArticle8) { $text += ' (extra)' }
    '{0} {1}' -f [char]0x25CF, $text
}

function Get-SimpleSummary {
    param([object[]]$States)
    $required = @($States | Where-Object { $_.InArticle8 })
    $off = @($required | Where-Object { $_.Severity -eq 'Red' }).Count
    $check = @($required | Where-Object { $_.Severity -eq 'Orange' }).Count
    if ($off) { return '{0} of {1} required services are off' -f $off, $required.Count }
    if ($check) { return 'All required services are on, {0} to check' -f $check }
    'All required services are on'
}

function Show-LowerTab {
    param([ValidateSet('Events', 'Activity')][string]$Tab)
    $showEvents = $Tab -eq 'Events'
    $theme = $script:UI.Theme
    $script:UI.EventGrid.Visible = $showEvents
    $script:UI.RemarkLabel.Visible = $showEvents
    $script:UI.ActivityBox.Visible = -not $showEvents
    $script:UI.EventTab.BackColor = if ($showEvents) { $theme.Line } else { $theme.Back }
    $script:UI.ActivityTab.BackColor = if ($showEvents) { $theme.Back } else { $theme.Line }
}

function Set-StatusText {
    param([string]$Text)
    $script:UI.StatusLabel.Text = $Text
    $script:UI.StatusLabel.Refresh()
}

function Show-Message {
    param([string]$Text, [string]$Buttons = 'OK', [string]$Icon = 'Information')
    [Windows.Forms.MessageBox]::Show($script:UI.Form, $Text, $script:AppTitle, $Buttons, $Icon)
}

function Get-SelectedServiceName {
    @($script:UI.ServiceGrid.SelectedRows | ForEach-Object { $_.Tag })
}

function Update-DetailLabel {
    $selected = @(Get-SelectedServiceName)
    if ($selected.Count -ne 1) {
        $script:UI.DetailLabel.Text = 'Blue = extra check, not in Article 8. Select a service to see why it matters. Use Ctrl to select more than one.'
        return
    }
    $state = $script:Session.Current.Services | Where-Object { $_.Name -eq $selected[0] }
    $script:UI.DetailLabel.Text = '{0}: {1}. {2} Default start type: {3}.' -f $state.Name, ($state.Findings -join '; '), $state.Why, (Format-StartType $state.DefaultStart)
}

function Update-ServiceGrid {
    param($Scan)
    $grid = $script:UI.ServiceGrid
    $grid.Rows.Clear()
    foreach ($s in $Scan.Services) {
        $started = if ($s.StartedAt) { Format-Timestamp $s.StartedAt } else { '-' }
        $index = $grid.Rows.Add($s.Name, $s.Label, (Get-SimpleState $s), $s.DisplayName, $s.Status, (Format-StartType $s.StartType), $started, (Format-Duration $s.Uptime), ($s.Findings -join '; '), '')
        $row = $grid.Rows[$index]
        $row.Tag = $s.Name
        foreach ($column in 'State', 'Name', 'Status', 'Finding') {
            $row.Cells[$column].Style.ForeColor = $script:UI.Theme[$s.Level]
            $row.Cells[$column].Style.SelectionForeColor = $script:UI.Theme[$s.Level]
        }
        if (Test-NeedsRepair $s) {
            $button = $row.Cells['Action']
            $button.Value = 'Enable'
            $button.ToolTipText = "Restore $($s.Name). The original state is saved first."
            $button.Style.ForeColor = $script:UI.Theme.AccentText
            $button.Style.SelectionForeColor = $script:UI.Theme.AccentText
            $button.Style.BackColor = $script:UI.Theme.Accent
            $button.Style.SelectionBackColor = $script:UI.Theme.Accent
        }
        $row.Cells['Name'].ToolTipText = $s.Why
        $row.Cells['Label'].ToolTipText = $s.Why
        $row.Cells['Finding'].ToolTipText = $s.Findings -join [Environment]::NewLine
    }
    $grid.ClearSelection()
    Update-DetailLabel
}

function Invoke-RowAction {
    # Handles a click on the Enable button inside a table row.
    param([int]$RowIndex, [int]$ColumnIndex)
    $grid = $script:UI.ServiceGrid
    if ($RowIndex -lt 0 -or $ColumnIndex -ne $grid.Columns['Action'].Index) { return }
    $row = $grid.Rows[$RowIndex]
    if ($row.Cells['Action'].Value) { Invoke-EnableAction @($row.Tag) }
}

function Update-EventGrid {
    param($Evidence)
    $grid = $script:UI.EventGrid
    $grid.Rows.Clear()
    $flagged = 0
    foreach ($e in $Evidence.Findings) {
        $index = $grid.Rows.Add((Format-Timestamp $e.Time), $e.Service, "$($e.Event) ($($e.EventId))", $e.Details, $e.Actor)
        $isLogCleared = $e.EventId -in 104, 1102
        $isServiceChange = $e.EventId -eq 7040 -or $e.Event -eq 'Stopped'
        if ($isLogCleared) { $grid.Rows[$index].DefaultCellStyle.ForeColor = $script:UI.Theme.Red }
        elseif ($isServiceChange) { $grid.Rows[$index].DefaultCellStyle.ForeColor = $script:UI.Theme.Orange }
        if ($isLogCleared -or $isServiceChange) { $flagged++ }
    }
    $grid.ClearSelection()
    $script:UI.EventTab.Text = 'Event log ({0}, {1} flagged)' -f $Evidence.Findings.Count, $flagged
    $script:UI.RemarkLabel.Text = $Evidence.Remarks -join '  '
}

function Update-ActivityBox {
    $lines = @('CHANGES MADE BY THIS TOOL') + @(Format-ChangeText $script:Session.Changes)
    $lines += '', 'SAVED REPORTS'
    if (-not $script:Session.Reports) { $lines += 'None yet.' }
    foreach ($r in $script:Session.Reports) {
        $lines += "$(Format-Timestamp $r.Time)  $($r.TextPath)", "  SHA-256 txt:  $($r.TextHash)", "  SHA-256 json: $($r.JsonHash)"
    }
    $script:UI.ActivityBox.Lines = [string[]]$lines
}

function Update-Scan {
    # Refreshes the window with a new scan, or with one that was just made. Returns nothing.
    param($Scan)
    $script:UI.Form.Cursor = 'WaitCursor'
    Set-StatusText 'Scanning...'
    try {
        if (-not $Scan) { $Scan = Invoke-Scan }
        $script:Session.Current = $scan
        Update-ServiceGrid $scan
        Update-EventGrid $scan.Evidence
        Update-ActivityBox
        $script:UI.SystemLabel.Text = '{0}    {1}    Booted: {2}    Scanned: {3}' -f $scan.System.ComputerName,
            $scan.System.Windows, (Format-Timestamp $scan.System.BootTime), (Format-Timestamp $scan.System.ScanTime)
        $count = @{ Green = 0; Orange = 0; Red = 0; Blue = 0 }
        foreach ($s in $scan.Services) { $count[$s.Level]++ }
        $script:UI.SummaryLabel.Text = '{0} OK    {1} to check    {2} off    {3} extra' -f $count.Green, $count.Orange, $count.Red, $count.Blue
        $script:UI.SimpleLabel.Text = Get-SimpleSummary $scan.Services
        $worst = if ($count.Red) { 'Red' } elseif ($count.Orange) { 'Orange' } else { 'Green' }
        $script:UI.SummaryLabel.ForeColor = $script:UI.Theme[$worst]
        $script:UI.SimpleLabel.ForeColor = $script:UI.Theme[$worst]
        $suffix = if ($script:Session.Changes) { '' } else { ' Nothing was changed.' }
        Set-StatusText "Scan complete.$suffix"
    }
    catch {
        Set-StatusText 'Scan failed.'
        [void](Show-Message "The scan failed: $($_.Exception.Message)" 'OK' 'Error')
    }
    finally { $script:UI.Form.Cursor = 'Default' }
}

function Select-ReportFolder {
    $dialog = New-Object Windows.Forms.FolderBrowserDialog
    $dialog.Description = 'Where should the reports be saved?'
    $dialog.SelectedPath = $script:Session.ReportRoot
    try {
        if ($dialog.ShowDialog($script:UI.Form) -ne 'OK') { return $false }
        $script:Session.ReportRoot = $dialog.SelectedPath
        Set-StatusText "Reports go to: $($script:Session.ReportRoot)"
        return $true
    }
    finally { $dialog.Dispose() }
}

function Invoke-ExportAction {
    # Returns $true when a report was saved.
    if (-not $script:Session.Current) { return }
    if (-not (Select-ReportFolder)) { return }
    try {
        if ($script:Session.Original) {
            $report = Save-Report -Original $script:Session.Original -Current $script:Session.Current -Changes $script:Session.Changes -Kind Report
        }
        else { $report = Save-Report -Original $script:Session.Current -Kind Report }
    }
    catch {
        [void](Show-Message "The report could not be saved: $($_.Exception.Message)" 'OK' 'Error')
        return
    }
    $script:Session.UnsavedChange = $false
    Update-ActivityBox
    Show-LowerTab 'Activity'
    [void](Show-Message "Report saved to:`n$($report.TextPath)`n`nSHA-256 (txt):`n$($report.TextHash)`n`nPost this hash in the ticket now. To copy it: Details, then 'Changes and reports'.")
}

function Invoke-EnableAction {
    param([string[]]$Names)
    if (-not $Names) {
        [void](Show-Message 'Select one or more services in the table first.')
        return
    }

    # Always scan again, so the saved state is the state right before the change.
    Update-Scan
    $before = $script:Session.Current
    $targets = @($before.Services | Where-Object { $Names -contains $_.Name -and (Test-NeedsRepair $_) })
    if (-not $targets) {
        [void](Show-Message 'Nothing to change: these services are running with a normal start type, or cannot be changed.')
        return
    }

    # No saved evidence means no changes.
    try { $report = Save-Report -Original $before -Kind PreChange }
    catch {
        [void](Show-Message "Nothing was changed, because the original state could not be saved: $($_.Exception.Message)" 'OK' 'Error')
        return
    }
    Update-ActivityBox

    $question = "State recorded. Changing services now. Original state saved to $($report.TextPath).`n`nServices: $($targets.Name -join ', ')`n`nClick Cancel to leave everything as it is."
    if ((Show-Message $question 'OKCancel' 'Warning') -ne 'OK') {
        Set-StatusText 'Cancelled. Nothing was changed.'
        return
    }

    if (-not $script:Session.Original) { $script:Session.Original = $before }
    $script:Session.UnsavedChange = $true
    $newChanges = @()
    $script:UI.Form.Enabled = $false
    try {
        foreach ($target in $targets) {
            Set-StatusText "Restoring $($target.Name)..."
            $records = @(Repair-ServiceState $target)
            $newChanges += $records
            $script:Session.Changes += $records
        }
    }
    finally { $script:UI.Form.Enabled = $true }

    Update-Scan
    Show-LowerTab 'Activity'
    $failed = @($newChanges | Where-Object { -not $_.Succeeded })
    if ($failed) {
        $list = ($failed | ForEach-Object { "$($_.Service): $($_.Action) - $($_.Result)" }) -join "`n"
        [void](Show-Message "Some changes failed:`n`n$list" 'OK' 'Warning')
    }
    Set-StatusText 'Done. Now export the report.'
}

function Confirm-Close {
    param($Closing)
    if (-not $script:Session.UnsavedChange) { return }
    $answer = Show-Message 'Services were changed, but the final report is not exported yet. Export it now?' 'YesNoCancel' 'Warning'
    if ($answer -eq 'Yes') { Invoke-ExportAction }
    if ($answer -eq 'Cancel' -or ($answer -eq 'Yes' -and $script:Session.UnsavedChange)) { $Closing.Cancel = $true }
}

#endregion

#region Entry point -----------------------------------------------------------------------

function Invoke-ServiceChecker {
    $isSta = [Threading.Thread]::CurrentThread.GetApartmentState() -eq 'STA'
    if (-not (Test-IsAdministrator) -or -not $isSta) {
        try { Clear-Host } catch { Write-Verbose 'This host has no console to clear.' }
        Write-Host 'RBW Service Checker needs administrator rights. Please accept the Windows prompt.' -ForegroundColor Cyan
        Start-ElevatedCopy
        return
    }

    Remove-TemporaryCopy
    Show-Banner
    $eye = New-EyeAnimation
    try {
        Show-EyeOpening $eye
        Add-Type -AssemblyName System.Windows.Forms, System.Drawing, System.ServiceProcess
        [Windows.Forms.Application]::EnableVisualStyles()
        $script:Session.Current = Invoke-Scan
        Show-Checklist $script:Session.Current
        # The checklist prints one line per service, plus the legend and closing text (7 lines).
        Start-EyeBlinking $eye ($script:ServiceCatalog.Count + 7)
        Start-Sleep -Milliseconds 1500

        $form = New-MainWindow
        try { [void]$form.ShowDialog() } finally { $form.Dispose() }
    }
    finally { Stop-EyeAnimation $eye }
}

try { Invoke-ServiceChecker }
catch {
    Write-Host "RBW Service Checker stopped: $($_.Exception.Message)" -ForegroundColor Red
    # Keep the window open when it was started by double click or "Run with PowerShell".
    if ((Get-ScriptOrigin).Path) { [void](Read-Host 'Press Enter to close') }
}

#endregion
