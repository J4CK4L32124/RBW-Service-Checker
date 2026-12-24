<#
    Developer checks for RBWServiceChecker.ps1. Not needed on a suspect's PC.
    Loads the functions without starting the tool. Real services are only read; every
    changing function is replaced by a fake or aimed at a service name that does not exist.
#>
param([string]$ScreenshotFolder)

$toolPath = Join-Path (Split-Path $PSScriptRoot) 'RBWServiceChecker.ps1'
$failures = 0
function Assert-That {
    param([bool]$Condition, [string]$Name)
    if ($Condition) { Write-Host "PASS  $Name" -ForegroundColor Green }
    else { Write-Host "FAIL  $Name" -ForegroundColor Red; $script:failures++ }
}

# --- File format and syntax ---
$bytes = [IO.File]::ReadAllBytes($toolPath)
Assert-That ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) 'File has a UTF-8 BOM'
Assert-That ($bytes[3] -eq 13 -or $bytes[3] -eq 10) 'First line is empty (needed for irm | iex)'
$parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($toolPath, [ref]$null, [ref]$parseErrors)
Assert-That (-not $parseErrors) 'Script parses without errors'

# --- Load everything except the entry point (the last statement) ---
Add-Type -AssemblyName System.Windows.Forms, System.Drawing, System.ServiceProcess
$statements = $ast.EndBlock.Statements
$source = ($statements | Select-Object -First ($statements.Count - 1) | ForEach-Object { $_.Extent.Text }) -join "`r`n"
. ([scriptblock]::Create($source))

$services = 'SysMain', 'PcaSvc', 'DPS', 'EventLog', 'Appinfo', 'bam', 'DiagTrack', 'DusmSvc', 'CDPSvc', 'WSearch', 'Dnscache', 'Schedule'
function Get-Fingerprint { ($services | ForEach-Object { $s = Get-Service $_ -ErrorAction SilentlyContinue; "$_=$($s.Status)/$($s.StartType)" }) -join ';' }
$fingerprint = Get-Fingerprint
Assert-That (-not (Compare-Object $services $script:ServiceCatalog.Name)) 'Catalog holds the 12 requested services'

# --- Colors and findings, with made-up states ---
$boot = (Get-Date).AddHours(-10)
function Get-Assessed {
    param([string]$Name = 'DPS', [string]$Status = 'Running', [string]$StartType = 'Automatic', $StartedAt = $boot.AddMinutes(1), $ExitCode = 0, $Events = @(), [bool]$Mismatch)
    $definition = $script:ServiceCatalog | Where-Object { $_.Name -eq $Name }
    $state = [pscustomobject]@{ Name = $Name; Status = $Status; StartType = $StartType; DefaultStart = $definition.DefaultStart; RegistryMismatch = $Mismatch
        IsDriver = $false; SharedCount = 1; StartedAt = $StartedAt; ExitCode = $ExitCode; Level = ''; Findings = @() }
    Set-ServiceAssessment $state $definition $boot $Events
    $state
}
Assert-That ((Get-Assessed).Level -eq 'Green') 'Running since boot is green'
Assert-That ((Get-Assessed -StartedAt $boot.AddMinutes(5)).Level -eq 'Green') 'Delayed start within the threshold is green'
$late = Get-Assessed -StartedAt $boot.AddHours(9)
Assert-That ($late.Level -eq 'Orange' -and "$($late.Findings)" -match 'Restarted after boot') 'Late start is orange, restarted after boot'
Assert-That ((Get-Assessed -Name Appinfo -StartType Manual -StartedAt $boot.AddHours(9)).Level -eq 'Green') 'On-demand service started late is green'
Assert-That ((Get-Assessed -StartType Manual).Level -eq 'Orange') 'Wrong start type is orange'
Assert-That ((Get-Assessed -Name PcaSvc -StartType Manual).Level -eq 'Green') 'PcaSvc accepts Manual'
Assert-That ((Get-Assessed -StartType Disabled).Level -eq 'Red') 'Running but disabled is red'
$never = Get-Assessed -Status Stopped -ExitCode 1077 -StartedAt $null
Assert-That ($never.Level -eq 'Red' -and "$($never.Findings)" -match 'not started since boot') 'Exit code 1077 means not started since boot'
Assert-That ("$((Get-Assessed -Status Stopped -StartedAt $null).Findings)" -match 'did run since boot') 'Other exit codes mean stopped during this boot'
Assert-That ((Get-Assessed -Status Missing).Level -eq 'Red') 'Missing is red'
Assert-That ((Get-Assessed -Status 'Access denied').Level -eq 'Orange') 'Access denied is orange'
Assert-That ((Get-Assessed -Mismatch $true).Level -eq 'Orange') 'Direct registry edit is orange'
$typeEvent = [pscustomobject]@{ Service = 'DPS'; EventId = 7040; Event = 'Start type changed'; Time = $boot }
Assert-That ((Get-Assessed -Events $typeEvent).Level -eq 'Orange') 'Logged start type change is orange'

# --- Event parsing, independent of the Windows language ---
$record = [pscustomobject]@{ TimeCreated = Get-Date; Id = 7036; LogName = 'System'; UserId = $null }
$hex = -join ([Text.Encoding]::Unicode.GetBytes("DPS/1`0") | ForEach-Object { $_.ToString('X2') })
$xml = [xml]"<Event xmlns='x'><EventData><Data Name='param1'>Beleid</Data><Data Name='param2'>gestopt</Data><Binary>$hex</Binary></EventData></Event>"
$finding = ConvertFrom-StateChangeEvent $record $xml @{}
Assert-That ($finding.Service -eq 'DPS' -and $finding.Event -eq 'Stopped') '7036 parsed from a Dutch event'
$xml = [xml]"<Event xmlns='x'><EventData><Data Name='param1'>X</Data><Data Name='param2'>uitgeschakeld</Data><Data Name='param3'>auto</Data><Data Name='param4'>SysMain</Data></EventData></Event>"
$record.UserId = New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
$finding = ConvertFrom-StartTypeEvent $record $xml
Assert-That ($finding.Service -eq 'SysMain' -and $finding.Actor -match 'SYSTEM') '7040 parsed with the account that made the change'
$xml = [xml]"<Event xmlns='x'><UserData><LogFileCleared xmlns='y'><SubjectUserName>bob</SubjectUserName><SubjectDomainName>PC</SubjectDomainName><Channel>System</Channel></LogFileCleared></UserData></Event>"
$record.Id = 104
$finding = ConvertFrom-LogClearedEvent $record $xml
Assert-That ($finding.Actor -eq 'PC\bob' -and $finding.Details -match 'System') '104 parsed with user and channel'

# --- Error handling, on a service that does not exist ---
$ghost = [pscustomobject]@{ Name = 'RbwNoSuchService'; DefaultStart = 'Automatic'; AlsoNormal = @(); Why = '' }
$ghostState = Get-ServiceState $ghost @{}
Assert-That ($ghostState.Status -eq 'Missing') 'Unknown service is reported as Missing'
$typeResult = Restore-StartType $ghostState
$startResult = Start-CheckedService $ghostState
Assert-That (-not $typeResult.Succeeded -and $typeResult.Result -match '1060') 'Failed start type change is reported'
Assert-That (-not $startResult.Succeeded -and $startResult.Result -match '1060') 'Failed start is reported'

# --- Relaunch as administrator, with a fake Start-Process (no UAC prompt) ---
function Start-Process { param($FilePath, $ArgumentList, $Verb, $ErrorAction) $script:launch = @{ File = $FilePath; Arguments = $ArgumentList; Verb = $Verb }; if ($script:decline) { throw 'declined' } }
$script:decline = $false
Start-ElevatedCopy
$copyPath = [regex]::Match($script:launch.Arguments, '-File "(.+)"').Groups[1].Value
$copyErrors = $null
[void][Management.Automation.Language.Parser]::ParseFile($copyPath, [ref]$null, [ref]$copyErrors)
Assert-That ($script:launch.Verb -eq 'RunAs' -and (Test-Path $script:launch.File) -and -not $copyErrors) 'irm | iex start makes a valid temporary copy and asks for elevation'
Assert-That ([IO.File]::ReadAllText($copyPath).IndexOf([char]0x2588) -gt 0) 'Temporary copy keeps the banner characters'
Remove-Item -LiteralPath $copyPath
$script:decline = $true
try { Start-ElevatedCopy; $declined = $false } catch { $declined = $_.Exception.Message -match 'not granted' }
$copyPath = [regex]::Match($script:launch.Arguments, '-File "(.+)"').Groups[1].Value
Assert-That ($declined -and -not (Test-Path $copyPath)) 'Declined UAC prompt is reported and the copy is removed'
Remove-Item function:Start-Process

# --- Snake eye ---
foreach ($openness in 0, 0.35, 0.7, 1) {
    $frame = @(Get-EyeFrame $openness $true)
    Assert-That ($frame.Count -eq 11 -and -not ($frame | Where-Object { $_.Length -ne 35 })) "Eye frame $openness always has the same size"
}
Assert-That (-not ((Get-EyeFrame 1 $false) -join '' -match '[^\x20-\x7E]')) 'Eye has an ASCII fallback'

# --- Banner and terminal symbols ---
Assert-That ((Get-ChecklistSymbol $true $true).Green -eq [string][char]0x2713) 'Windows Terminal gets a real check mark'
Assert-That ((Get-ChecklistSymbol $false $false).Red -match 'X') 'Checklist has an ASCII fallback'
Assert-That (-not (Test-BlockCharacterSupport -Sample 'broken text')) 'Wrongly decoded banner falls back to ASCII'
Show-Banner

# --- Real, read-only scan and report ---
$testFolder = Join-Path ([IO.Path]::GetTempPath()) ('rbw-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $testFolder | Out-Null
$script:Session.ReportRoot = $testFolder
$timer = [Diagnostics.Stopwatch]::StartNew()
$scan = Invoke-Scan
Write-Host ('      scan took {0:0.0}s' -f $timer.Elapsed.TotalSeconds)
Assert-That ($scan.Services.Count -eq 12) 'Real scan returns 12 services'
$blue = @($scan.Services | Where-Object { $_.Level -eq 'Blue' })
Assert-That (-not (Compare-Object $blue.Name @('CDPSvc', 'DiagTrack', 'Dnscache'))) 'Exactly the 3 services outside Article 8 are blue'
$off = [pscustomobject]@{ InArticle8 = $false; Level = 'Red'; Severity = ''; Findings = @('Disabled') }
Set-DisplayLevel $off
Assert-That ($off.Level -eq 'Blue' -and $off.Severity -eq 'Red' -and "$($off.Findings)" -match 'Disabled') 'A disabled extra is blue but still marked as off'
Show-Checklist $scan
$report = Save-Report -Original $scan -Kind PreChange
$jsonPath = $report.TextPath -replace 'txt$', 'json'
$parsed = Get-Content $jsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
Assert-That ($parsed.originalState.services.Count -eq 12 -and $parsed.madeBy -eq 'Made by Joel') 'JSON report is complete'
Assert-That ((Get-FileHash $report.TextPath).Hash -eq $report.TextHash) 'Text hash matches the file'
Assert-That ((Get-Content $report.TextPath -Raw) -match $report.JsonHash) 'Text report contains the JSON hash'

# --- Window and the enable flow, with fake dialogs and a fake repair ---
$script:messages = @()
$script:answer = 'Cancel'
$script:repaired = @()
function Show-Message { param($Text, $Buttons, $Icon) $script:messages += $Text; $script:answer }
function Repair-ServiceState { param($State) $script:repaired += $State.Name; New-ChangeRecord $State 'Fake change' $true 'OK' }
function Select-ReportFolder { $true }
function Invoke-Scan {
    $copy = $script:scan | Select-Object *
    $copy.Services = @($script:scan.Services | ForEach-Object { $_ | Select-Object * })
    $copy.Services[2].Status = 'Stopped'; $copy.Services[2].Level = 'Red'; $copy.Services[2].Severity = 'Red'
    $copy
}
function Save-Screenshot {
    param([string]$Name)
    if (-not $ScreenshotFolder) { return }
    [Windows.Forms.Application]::DoEvents()
    $bitmap = New-Object Drawing.Bitmap($form.Width, $form.Height)
    $form.DrawToBitmap($bitmap, (New-Object Drawing.Rectangle(0, 0, $form.Width, $form.Height)))
    $bitmap.Save((Join-Path $ScreenshotFolder "$Name.png"))
    $bitmap.Dispose()
}
$form = New-MainWindow
$form.Show()
[Windows.Forms.Application]::DoEvents()
Assert-That ($form.Text -eq "RBW Service Checker $([char]0x2014) by Joel") 'Window title'
Assert-That ($script:UI.ServiceGrid.Rows.Count -eq 12 -and $script:UI.ServiceGrid.SelectedRows.Count -eq 0) 'Grid is filled and nothing is preselected'
$grid = $script:UI.ServiceGrid
Assert-That ($grid.Columns['Name'].Visible -and $grid.Rows[0].Cells['Name'].Value -eq 'SysMain' -and $grid.Columns['Label'].Visible -and -not $grid.Columns['Finding'].Visible -and -not $script:UI.LowerPanel.Visible) 'Starts in the simple view, with the exact service names'
Assert-That ($grid.Rows[2].Cells['State'].Value -match 'Off$' -and $grid.Rows[3].Cells['State'].Value -match 'On$' -and $grid.Rows[11].Cells['State'].Value -match 'extra') 'Simple view uses plain words'
Save-Screenshot 'simple'
Set-WindowView -Detailed $true
Assert-That ($grid.Columns['Finding'].Visible -and -not $grid.Columns['Label'].Visible -and $script:UI.LowerPanel.Visible) 'Details shows everything'
Save-Screenshot 'main'
Set-WindowView -Detailed $false

Invoke-EnableAction @('DPS')
Assert-That (-not $script:repaired -and "$script:messages" -match 'State recorded. Changing services now. Original state saved to') 'Cancel changes nothing, state is saved first'
$action = $script:UI.ServiceGrid.Columns['Action'].Index
Assert-That ($script:UI.ServiceGrid.Rows[2].Cells[$action].Value -eq 'Enable' -and -not $script:UI.ServiceGrid.Rows[3].Cells[$action].Value) 'Only flagged rows have an Enable button'
$script:answer = 'OK'
Invoke-RowAction 3 $action
Invoke-RowAction 2 0
Assert-That (-not $script:repaired) 'Clicking elsewhere in the table changes nothing'
Invoke-RowAction 2 $action
Assert-That ("$script:repaired" -eq 'DPS') 'The row button changes only that service'
$script:repaired = @()
$script:Session.Changes = @()
Invoke-EnableAction @('DPS', 'EventLog')
Assert-That ("$script:repaired" -eq 'DPS') 'Only the flagged service is changed'
Assert-That ($script:Session.UnsavedChange -and $script:Session.Original) 'Original state is kept'
$script:Session.ReportRoot = Join-Path $testFolder 'no|folder'
$script:repaired = @()
Invoke-EnableAction @('DPS')
Assert-That (-not $script:repaired -and $script:messages[-1] -match 'Nothing was changed') 'No saved report means no changes'
$script:Session.ReportRoot = $testFolder
Invoke-ExportAction
$final = Get-Content ($script:Session.Reports[-1].TextPath -replace 'txt$', 'json') -Raw -Encoding UTF8 | ConvertFrom-Json
Assert-That ($final.changesByTool.Count -eq 1 -and $final.stateAfterChanges -and -not $script:Session.UnsavedChange) 'Final report lists the changes'
Set-WindowView -Detailed $true
Save-Screenshot 'activity'
if ($ScreenshotFolder) { Copy-Item $script:Session.Reports[-1].TextPath (Join-Path $ScreenshotFolder 'sample.txt') }
$form.Close()
$form.Dispose()

Remove-Item -LiteralPath $testFolder -Recurse
Assert-That ((Get-Fingerprint) -eq $fingerprint) 'No real service was changed'
Write-Host "`n$failures check(s) failed."
exit $failures
