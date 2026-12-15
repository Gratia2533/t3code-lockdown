<#
Read-only syntax, AST, and behavior tests for t3code-lockdown/scripts/lockdown.ps1.
Never modifies Windows User/Machine environment variables or C:\Program Files\T3Code.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Ps1Path = Join-Path $RepoRoot 't3code-lockdown\scripts\lockdown.ps1'
$BaselinePath = Join-Path $RepoRoot 't3code-lockdown\references\baseline.json'

function Assert-True {
  param([bool]$Condition, [string]$Message)
  if (-not $Condition) { throw "ASSERTION FAILED: $Message" }
}

Write-Host '[1/12] PowerShell AST syntax check...'
foreach ($f in @($Ps1Path, (Join-Path $RepoRoot 't3code-lockdown\scripts\audit_windows.ps1'))) {
  $tokens = $null
  $errors = $null
  [void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$tokens, [ref]$errors)
  Assert-True ($errors.Count -eq 0) "Syntax errors in $($f): $($errors | Out-String)"
}
Write-Host '      PASS'

$TmpDir = Join-Path ([IO.Path]::GetTempPath()) ("t3lock-ps1-test-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null
$OrigLoc = Get-Location
Set-Location $TmpDir

try {
  Write-Host '[2/12] Verify -Backend Wsl without -CheckWsl fails closed (never claims safe)...'
  $outWsl = & powershell -NoProfile -ExecutionPolicy Bypass -File $Ps1Path -Mode Verify -Backend Wsl -PolicyPath (Join-Path $TmpDir 'nonexistent.json') -Json | Out-String
  $codeWsl = $LASTEXITCODE
  $jsonWsl = $outWsl | ConvertFrom-Json
  Assert-True ($codeWsl -ne 0) "Expected non-zero exit code without -CheckWsl, got $codeWsl"
  Assert-True ($jsonWsl.safeToClaimLocked -eq $false) 'Expected safeToClaimLocked=false without -CheckWsl'
  Write-Host "      PASS (verdict=$($jsonWsl.verdict), exit=$codeWsl)"

  Write-Host '[3/12] Verify -Backend Windows rejects missing policy...'
  $missingPol = Join-Path $TmpDir 'missing-policy.json'
  $outMiss = & powershell -NoProfile -ExecutionPolicy Bypass -File $Ps1Path -Mode Verify -Backend Windows -PolicyPath $missingPol -T3Home (Join-Path $TmpDir 't3home') -Json | Out-String
  $codeMiss = $LASTEXITCODE
  $jsonMiss = $outMiss | ConvertFrom-Json
  Assert-True ($codeMiss -eq 1) "Expected exit 1 for missing policy, got $codeMiss"
  Assert-True ($jsonMiss.verdict -eq 'FAIL') "Expected FAIL verdict, got $($jsonMiss.verdict)"
  Write-Host '      PASS'

  Write-Host '[4/12] Verify -Backend Windows detects drift on mock t3.cmd (version 0.1.99)...'
  $t3Home = Join-Path $TmpDir 't3home-drift'
  New-Item -ItemType Directory -Force -Path (Join-Path $t3Home 'userdata') | Out-Null
  $strictPol = Join-Path $TmpDir 'strict-policy.json'
  $strictObj = [ordered]@{
    schemaVersion = 1
    organization  = 'TestOrg'
    limits        = [ordered]@{
      telemetry           = $false
      connect             = $false
      webhookTasks        = $false
      browserCookieImport = $false
      previewTunnel       = $false
      worktreeLayoutCommands = $false
      updates             = [ordered]@{ mode = 'off'; allowNightly = $false }
    }
    settings      = [ordered]@{
      enableProviderUpdateChecks = [ordered]@{ value = $false; locked = $true }
      'agentFeedback.mode'       = [ordered]@{ value = 'off'; locked = $true }
    }
  }
  $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
  [IO.File]::WriteAllText($strictPol, ($strictObj | ConvertTo-Json -Depth 10), $utf8NoBom)

  $fixtureAdmx = Join-Path $TmpDir 'fixture.admx'
  [IO.File]::WriteAllText($fixtureAdmx, '<?xml version="1.0" encoding="utf-8"?><policyDefinitions xmlns="http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions"><policies><policy name="New''Telemetry" class="Machine"><elements><boolean id="NewTelemetry_enabled" valueName="NewTelemetry_enabled"/></elements></policy></policies></policyDefinitions>', $utf8NoBom)

  $mockCmd = Join-Path $TmpDir 'mock-t3.cmd'
  $mockBody = @'
@echo off
if "%~1"=="--version" goto ver
if "%~1"=="--help" goto mainhelp
if "%~1"=="status" goto status
if "%~1"=="policy" goto policy
exit /b 1

:ver
echo t3 v0.1.99
exit /b 0

:mainhelp
echo SUBCOMMANDS
echo   status   desc
echo   policy   desc
echo   brandnew desc
exit /b 0

:status
echo   T3 Connect     off
exit /b 0

:policy
if "%~2"=="--help" goto polhelp
if "%~2"=="check" goto polcheck
if "%~2"=="show" goto polshow
if "%~2"=="templates" goto poltpl
exit /b 1

:polhelp
echo SUBCOMMANDS
echo   check   desc
echo   show    desc
echo   templates desc
exit /b 0

:polcheck
echo Managed by TestOrg (%~3, fingerprint deadbeef1234).
exit /b 0

:polshow
echo Managed by TestOrg (fingerprint deadbeef1234).
echo No running server.
exit /b 0

:poltpl
mkdir "%~3\windows" 2>nul
copy /y "%~dp0fixture.admx" "%~3\windows\t3code.admx" >nul
exit /b 0
'@
  [IO.File]::WriteAllText($mockCmd, ($mockBody -replace "`r?`n", "`r`n"), [Text.Encoding]::ASCII)

  # Snapshot mode test with mock t3.cmd
  $snapOut = & powershell -NoProfile -ExecutionPolicy Bypass -File $Ps1Path -Mode Snapshot -T3Bin $mockCmd | Out-String
  $snapCode = $LASTEXITCODE
  $snapJson = $snapOut | ConvertFrom-Json
  Assert-True ($snapCode -eq 0) "Expected Snapshot exit 0, got $snapCode"
  Assert-True ($snapJson.version -eq '0.1.99') "Expected snapshot version 0.1.99, got $($snapJson.version)"
  Assert-True ($null -eq $snapJson.admxError) "Unexpected snapshot admxError: $($snapJson.admxError)"
  Assert-True ($snapJson.diffAgainstBaseline.detected -eq $true) 'Expected snapshot drift detected=true'
  Write-Host '      PASS (Snapshot drift detected)'

  Write-Host '[5/12] Verify -Backend Windows -Profile Strict validates policy content and surfaces drift...'
  $outDrift = & powershell -NoProfile -ExecutionPolicy Bypass -File $Ps1Path -Mode Verify -Backend Windows -Profile Strict -PolicyPath $strictPol -T3Home $t3Home -T3Bin $mockCmd -Json | Out-String
  $jsonDrift = $outDrift | ConvertFrom-Json
  $polCheck = @($jsonDrift.checks | Where-Object { $_.id -eq 'policy.file' })[0]
  $driftCheck = @($jsonDrift.checks | Where-Object { $_.id -eq 'drift.version' })[0]
  $schemaCheck = @($jsonDrift.checks | Where-Object { $_.id -eq 'drift.policy_schema' })[0]
  Assert-True ($polCheck.status -eq 'PASS') "Expected policy.file PASS, got $($polCheck.status) ($($polCheck.message))"
  Assert-True ($driftCheck.status -eq 'DRIFT_DETECTED') "Expected drift.version DRIFT_DETECTED, got $($driftCheck.status) ($($driftCheck.message))"
  Assert-True ($schemaCheck.status -eq 'DRIFT_DETECTED') "Expected drift.policy_schema DRIFT_DETECTED, got $($schemaCheck.status) ($($schemaCheck.message))"
  Assert-True ($jsonDrift.safeToClaimLocked -eq $false) 'Expected safeToClaimLocked=false when drifted'
  Write-Host '      PASS'

  Write-Host '[6/12] Version-gated policy keys follow the installed t3 version...'
  . (Join-Path $RepoRoot 't3code-lockdown\scripts\audit_windows.ps1')
  $baseObj = (Read-Utf8Text $BaselinePath) | ConvertFrom-Json
  foreach ($v in @('0.1.11', '', $null)) {
    $spec = (Get-BaselineForVersion -BaselineObj $baseObj -Version $v -ForPolicy)['profiles']['strict']
    Assert-True (-not $spec['limits'].Contains('worktreeLayoutCommands')) "worktreeLayoutCommands must be omitted for t3 '$v'"
    Assert-True (-not $spec['limits'].Contains('linkedEnvironments')) "linkedEnvironments must be omitted for t3 '$v'"
    Assert-True (-not $spec['settings'].Contains('agentFeedback.mode')) "agentFeedback.mode must be omitted for t3 '$v'"
    Assert-True ($spec['settings'].Contains('enableProviderUpdateChecks')) "enableProviderUpdateChecks must stay for t3 '$v'"
  }
  foreach ($v in @('0.1.13', 'v0.1.14-nightly.20261130.5465')) {
    $spec = (Get-BaselineForVersion -BaselineObj $baseObj -Version $v -ForPolicy)['profiles']['strict']
    Assert-True ($spec['limits']['worktreeLayoutCommands'] -eq $false) "worktreeLayoutCommands must be locked for t3 '$v'"
    Assert-True (-not $spec['limits'].Contains('linkedEnvironments')) "linkedEnvironments must be omitted for t3 '$v'"
    Assert-True ($spec['settings']['agentFeedback.mode']['value'] -eq 'off') "agentFeedback.mode must be locked off for t3 '$v'"
  }
  foreach ($v in @('0.1.15', '0.1.16')) {
    $spec = (Get-BaselineForVersion -BaselineObj $baseObj -Version $v -ForPolicy)['profiles']['standard']
    Assert-True ($spec['limits']['linkedEnvironments'] -eq $false) "linkedEnvironments must be locked for t3 '$v'"
  }
  $omit = Get-OmittedPolicyKeys -BaselineObj $baseObj -ProfileKey 'standard' -Version '0.1.11'
  Assert-True (@($omit) -contains 'settings.agentFeedback.mode') 'Expected settings.agentFeedback.mode in omitted keys for 0.1.11'
  Assert-True (@($omit) -contains 'limits.linkedEnvironments') 'Expected limits.linkedEnvironments in omitted keys for 0.1.11'
  $old = Get-BaselineForVersion -BaselineObj $baseObj -Version '0.1.11'
  Assert-True (-not $old['admxPolicies'].Contains('WorktreeLayoutCommands')) 'WorktreeLayoutCommands must not be expected from 0.1.11'
  Assert-True (-not $old['admxPolicies'].Contains('LinkedEnvironments')) 'LinkedEnvironments must not be expected from 0.1.11'
  Assert-True (@($old['admxPolicies']['AllowedDrivers']) -contains 'AllowedDrivers_grok') 'AllowedDrivers_grok must stay expected for 0.1.11'
  Assert-True (@($old['cliSubcommands']) -notcontains 'feedback') 'feedback must not be expected from 0.1.11'
  Assert-True (@($old['policySubcommands']) -notcontains 'settings') 'policy settings must not be expected from 0.1.11'
  $v16 = Get-BaselineForVersion -BaselineObj $baseObj -Version '0.1.16'
  Assert-True ($v16['admxPolicies'].Contains('LinkedEnvironments')) 'LinkedEnvironments must be expected from 0.1.16'
  Assert-True (@($v16['admxPolicies']['AllowedDrivers']) -notcontains 'AllowedDrivers_grok') 'AllowedDrivers_grok must not be expected from 0.1.16'
  foreach ($v in @($baseObj.auditedVersions)) {
    $nb = Get-BaselineForVersion -BaselineObj $baseObj -Version $v
    $snapFake = [ordered]@{ version = $v; admxPolicies = $nb['admxPolicies']; cliSubcommands = @($nb['cliSubcommands']); policySubcommands = @($nb['policySubcommands']) }
    $d = Compute-Drift -BaselineObj $baseObj -Snap $snapFake -RunningVersion $null
    Assert-True ($d.detected -eq $false) "Audited version $v surfaces must not report drift"
  }
  Write-Host '      PASS'

  Write-Host '[7/12] Verify reports INCOMPLETE (not a rejection) when t3 policy check cannot run...'
  $brokenCmd = Join-Path $TmpDir 'mock-t3-nocheck.cmd'
  $brokenBody = $mockBody.Replace(@'
:polcheck
echo Managed by TestOrg (%~3, fingerprint deadbeef1234).
exit /b 0
'@, @'
:polcheck
echo 't3' is not recognized as an internal or external command 1>&2
exit /b 127
'@)
  Assert-True ($brokenBody -ne $mockBody) 'Mock rewrite for the policy-check failure did not apply'
  [IO.File]::WriteAllText($brokenCmd, ($brokenBody -replace "`r?`n", "`r`n"), [Text.Encoding]::ASCII)
  $outBroken = & powershell -NoProfile -ExecutionPolicy Bypass -File $Ps1Path -Mode Verify -Backend Windows -Profile Strict -PolicyPath $strictPol -T3Home $t3Home -T3Bin $brokenCmd -Json | Out-String
  $jsonBroken = $outBroken | ConvertFrom-Json
  $gated = @($jsonBroken.checks | Where-Object { $_.id -eq 'policy.version_gated' })[0]
  Assert-True ($null -ne $gated) 'Expected a policy.version_gated check when policy check cannot run'
  Assert-True ($gated.status -eq 'INCOMPLETE') "Expected policy.version_gated INCOMPLETE, got $($gated.status) ($($gated.message))"
  Assert-True ($gated.message -like '*could not run*') "Expected 'could not run' in message, got: $($gated.message)"
  Assert-True ($gated.message -notlike '*rejected*') "Message must not claim a rejection: $($gated.message)"
  Assert-True ($jsonBroken.safeToClaimLocked -eq $false) 'Expected safeToClaimLocked=false when policy check cannot run'
  Write-Host '      PASS'

  Write-Host '[8/12] Policy path comparison ignores case and separator style on Windows...'
  Assert-True (Test-SamePolicyPath -A 'C:\ProgramData\T3Code\policy.json' -B 'c:/programdata/t3code/POLICY.json') 'Same path in different case/separators must match'
  Assert-True (-not (Test-SamePolicyPath -A 'C:\ProgramData\T3Code\policy.json' -B 'C:\ProgramData\Other\policy.json')) 'Different files must not match'
  Assert-True (-not (Test-SamePolicyPath -A '/mnt/c/ProgramData/T3Code/policy.json' -B 'C:\ProgramData\T3Code\policy.json')) 'WSL-style paths are not translated'
  Write-Host '      PASS'

  $okPolcheck = @'
:polcheck
echo Managed by TestOrg (%~3, fingerprint deadbeef1234).
exit /b 0
'@
  function New-MockT3 {
    param([string]$Name, [string]$PolcheckBlock)
    $body = $mockBody.Replace($okPolcheck, $PolcheckBlock)
    Assert-True ($body -ne $mockBody) "Mock rewrite for $Name did not apply"
    $path = Join-Path $TmpDir $Name
    [IO.File]::WriteAllText($path, ($body -replace "`r?`n", "`r`n"), [Text.Encoding]::ASCII)
    return $path
  }
  function Invoke-ApplyJson {
    param([string]$Exe, [string]$PolPath)
    $out = & powershell -NoProfile -ExecutionPolicy Bypass -File $Ps1Path -Mode Apply -Backend Windows -Profile Strict -PolicyPath $PolPath -T3Home $t3Home -T3Bin $Exe -Json | Out-String
    return ($out | ConvertFrom-Json)
  }

  Write-Host '[9/12] Apply aborts with "could not run" (not "rejected") when t3 policy check gets no answer...'
  foreach ($case in @(@{ code = 127; word = 'not found' }, @{ code = 124; word = 'timed out' }, @{ code = 126; word = 'not executable' })) {
    $exe = New-MockT3 "mock-t3-apply-$($case.code).cmd" (":polcheck`necho cannot run 1>&2`nexit /b $($case.code)`n")
    $pol = Join-Path $TmpDir "apply-$($case.code)\policy.json"
    $r = Invoke-ApplyJson -Exe $exe -PolPath $pol
    $acts = @($r.appliedActions) -join "`n"
    Assert-True (-not (Test-Path -LiteralPath $pol)) "exit $($case.code): policy must not be written"
    Assert-True ($acts -like '*ABORTED*could not run*') "exit $($case.code): expected 'could not run' in apply log, got: $acts"
    Assert-True ($acts -like "*$($case.word)*") "exit $($case.code): expected reason '$($case.word)' in apply log, got: $acts"
    Assert-True ($acts -like '*Nothing was written*') "exit $($case.code): expected 'Nothing was written', got: $acts"
    Assert-True ($acts -notlike '*rejected*') "exit $($case.code): apply log must not say rejected: $acts"
    $ap = @($r.checks | Where-Object { $_.id -eq 'apply.policy' })[0]
    Assert-True ($null -ne $ap -and $ap.status -eq 'INCOMPLETE') "exit $($case.code): expected apply.policy INCOMPLETE, got $($ap | ConvertTo-Json -Compress)"
    Assert-True ($r.verdict -ne 'VERIFIED' -and $r.safeToClaimLocked -eq $false) "exit $($case.code): must not be VERIFIED"
  }
  Write-Host '      PASS'

  Write-Host '[10/12] Apply reports an explicit rejection as rejected, with the t3 message...'
  $rejExe = New-MockT3 'mock-t3-apply-reject.cmd' (":polcheck`necho ERROR: ManagedPolicyFileError: excess property 1>&2`nexit /b 77`n")
  $rejPol = Join-Path $TmpDir 'apply-reject\policy.json'
  $r = Invoke-ApplyJson -Exe $rejExe -PolPath $rejPol
  $acts = @($r.appliedActions) -join "`n"
  Assert-True (-not (Test-Path -LiteralPath $rejPol)) 'Rejected policy must not be written'
  Assert-True ($acts -like '*ABORTED*rejected*exit 77*ManagedPolicyFileError*') "Expected rejection with exit code and t3 message, got: $acts"
  Assert-True ($acts -notlike '*could not run*') "A rejection must not be reported as could not run: $acts"
  $ap = @($r.checks | Where-Object { $_.id -eq 'apply.policy' })[0]
  Assert-True ($null -ne $ap -and $ap.status -eq 'FAIL') "Expected apply.policy FAIL, got $($ap | ConvertTo-Json -Compress)"
  Assert-True ($r.verdict -eq 'FAIL') "Expected FAIL verdict, got $($r.verdict)"
  Write-Host '      PASS'

  Write-Host '[11/12] Apply writes the policy when t3 accepts it...'
  $okPol = Join-Path $TmpDir 'apply-ok\policy.json'
  $r = Invoke-ApplyJson -Exe $mockCmd -PolPath $okPol
  $acts = @($r.appliedActions) -join "`n"
  $isAdminNow = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if ($isAdminNow) {
    Assert-True (Test-Path -LiteralPath $okPol) "Expected policy written, log: $acts"
    Assert-True ($acts -like '*wrote*') "Expected 'wrote' in apply log, got: $acts"
    Assert-True (@($r.checks | Where-Object { $_.id -eq 'apply.policy' }).Count -eq 0) 'No apply.policy check expected after a successful write'
    Write-Host '      PASS'
  } else {
    Assert-True ($acts -like '*needs Administrator*') "Expected the not-elevated abort, got: $acts"
    Write-Host '      PASS (not elevated: checked the abort message only)'
  }

  Write-Host '[12/12] Invoke-PolicyCheck times out a hung t3 and reports a missing one as 127...'
  $hangCmd = Join-Path $TmpDir 'mock-t3-hang.cmd'
  [IO.File]::WriteAllText($hangCmd, "@echo off`r`nping -n 30 127.0.0.1 >nul`r`nexit /b 0`r`n", [Text.Encoding]::ASCII)
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $hc = Invoke-PolicyCheck -Exe $hangCmd -File (Join-Path $TmpDir 'x.json') -TimeoutSec 2
  $sw.Stop()
  Assert-True ($hc.exitCode -eq 124) "Expected 124 for a hung t3, got $($hc.exitCode)"
  Assert-True ($sw.Elapsed.TotalSeconds -lt 20) "Timeout took too long: $($sw.Elapsed.TotalSeconds)s"
  Assert-True ((Get-PolicyCheckResult -ExitCode $hc.exitCode).state -eq 'not_run') 'Timeout must be not_run'
  $mc = Invoke-PolicyCheck -Exe (Join-Path $TmpDir 'no-such-t3.exe') -File (Join-Path $TmpDir 'x.json')
  Assert-True ($mc.exitCode -eq 127) "Expected 127 for a missing t3, got $($mc.exitCode)"
  Assert-True ((Get-PolicyCheckResult -ExitCode $null).state -eq 'not_run') 'No exit code must be not_run'
  Assert-True ((Get-PolicyCheckResult -ExitCode 77).state -eq 'rejected') 'Exit 77 must be rejected'
  $okc = Invoke-PolicyCheck -Exe $mockCmd -File (Join-Path $TmpDir 'path with space.json')
  Assert-True ($okc.exitCode -eq 0 -and $okc.output -like '*path with space.json*') "Batch t3 with a spaced path: got $($okc.exitCode) / $($okc.output)"
  Write-Host '      PASS'

  Write-Host 'ALL POWERSHELL TESTS PASSED.'
} finally {
  Set-Location $OrigLoc
  Remove-Item -LiteralPath $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
