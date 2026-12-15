<#
Reusable read-only inspection, policy builder, and drift helpers for lockdown.ps1.
Dot-sourced by lockdown.ps1. Compatible with Windows PowerShell 5.1+ and PowerShell 7+.
#>

function Read-Utf8Text {
  param([Parameter(Mandatory = $true)][string]$Path)
  $text = [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8)
  if ($text.Length -gt 0 -and [int][char]$text[0] -eq 0xFEFF) { $text = $text.Substring(1) }
  return $text
}

function Write-Utf8NoBom {
  param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Content)
  $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
  [IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function ConvertTo-Hashtable {
  param([Parameter(ValueFromPipeline = $true)]$InputObject)
  if ($null -eq $InputObject) { return $null }
  if ($InputObject -is [string] -or $InputObject -is [ValueType]) { return $InputObject }
  if ($InputObject -is [System.Collections.IDictionary]) {
    $ht = [ordered]@{}
    foreach ($k in $InputObject.Keys) { $ht[$k] = ConvertTo-Hashtable $InputObject[$k] }
    return $ht
  }
  if ($InputObject -is [pscustomobject]) {
    $ht = [ordered]@{}
    foreach ($prop in $InputObject.PSObject.Properties) {
      $ht[$prop.Name] = ConvertTo-Hashtable $prop.Value
    }
    return $ht
  }
  if ($InputObject -is [System.Collections.IEnumerable] -and -not ($InputObject -is [string])) {
    $arr = @()
    foreach ($item in $InputObject) { $arr += ,(ConvertTo-Hashtable $item) }
    return ,$arr
  }
  return $InputObject
}

function ConvertTo-VersionKey {
  # '0.1.13' / 'v0.1.14-nightly.X' -> [version]0.1.14 ; pre-release suffixes are ignored on purpose.
  param([string]$Version)
  if ([string]::IsNullOrWhiteSpace($Version)) { return $null }
  if ($Version.Trim() -match '^v?(\d+)\.(\d+)\.(\d+)') { return New-Object System.Version ([int]$Matches[1]), ([int]$Matches[2]), ([int]$Matches[3]) }
  return $null
}

function Test-VersionHas {
  # True when t3 $Version is known and at least the version that introduced an item.
  param([string]$Introduced, [string]$Version)
  $have = ConvertTo-VersionKey $Version
  $need = ConvertTo-VersionKey $Introduced
  if ($null -eq $have -or $null -eq $need) { return $false }
  return ($have -ge $need)
}

function Get-BaselineForVersion {
  <#
  Copy of the baseline narrowed to what t3 $Version supports (see `introducedIn` in baseline.json).
  -ForPolicy: drop policy keys an older or unknown version cannot parse (T3 Code refuses to start on them).
  Otherwise: drop CLI/ADMX surfaces an older version does not have; an unknown version keeps everything.
  #>
  param($BaselineObj, [string]$Version, [switch]$ForPolicy)
  $b = ConvertTo-Hashtable $BaselineObj
  $gated = if ($b.Contains('introducedIn') -and $b['introducedIn']) { $b['introducedIn'] } else { [ordered]@{} }
  if ($ForPolicy) {
    foreach ($profName in @($b['profiles'].Keys)) {
      $prof = $b['profiles'][$profName]
      foreach ($pair in @(@('policyLimits', 'limits'), @('policySettings', 'settings'))) {
        if (-not $gated.Contains($pair[0]) -or -not $prof.Contains($pair[1]) -or $null -eq $prof[$pair[1]]) { continue }
        foreach ($k in @($gated[$pair[0]].Keys)) {
          if (-not (Test-VersionHas -Introduced $gated[$pair[0]][$k] -Version $Version) -and $prof[$pair[1]].Contains($k)) { $prof[$pair[1]].Remove($k) }
        }
      }
    }
    # requiredUserSettingValues are never narrowed: a value stored in settings.json means the
    # installed version has that setting, so it is always checked.
    return $b
  }
  if ($null -eq (ConvertTo-VersionKey $Version)) { return $b }
  if ($gated.Contains('admxPolicies')) {
    foreach ($k in @($gated['admxPolicies'].Keys)) {
      if (-not (Test-VersionHas -Introduced $gated['admxPolicies'][$k] -Version $Version) -and $b['admxPolicies'].Contains($k)) { $b['admxPolicies'].Remove($k) }
    }
  }
  $removed = if ($b.Contains('removedIn') -and $b['removedIn']) { $b['removedIn'] } else { [ordered]@{} }
  if ($removed.Contains('admxElements') -and $removed['admxElements']) {
    foreach ($pol in @($removed['admxElements'].Keys)) {
      if (-not $b['admxPolicies'].Contains($pol)) { continue }
      $elemMap = $removed['admxElements'][$pol]
      $drop = @($elemMap.Keys | Where-Object { Test-VersionHas -Introduced $elemMap[$_] -Version $Version })
      if ($drop.Count -gt 0) { $b['admxPolicies'][$pol] = @($b['admxPolicies'][$pol] | Where-Object { $drop -notcontains $_ }) }
    }
  }
  foreach ($field in @('cliSubcommands', 'policySubcommands')) {
    if (-not $gated.Contains($field)) { continue }
    $drop = @($gated[$field].Keys | Where-Object { -not (Test-VersionHas -Introduced $gated[$field][$_] -Version $Version) })
    if ($drop.Count -gt 0) { $b[$field] = @($b[$field] | Where-Object { $drop -notcontains $_ }) }
  }
  return $b
}

function Get-OmittedPolicyKeys {
  param($BaselineObj, [string]$ProfileKey, [string]$Version)
  $full = (ConvertTo-Hashtable $BaselineObj)['profiles'][$ProfileKey]
  $narrow = (Get-BaselineForVersion -BaselineObj $BaselineObj -Version $Version -ForPolicy)['profiles'][$ProfileKey]
  $out = New-Object System.Collections.Generic.List[string]
  foreach ($sec in @('limits', 'settings')) {
    if (-not $full.Contains($sec) -or $null -eq $full[$sec]) { continue }
    foreach ($k in $full[$sec].Keys) { if (-not $narrow[$sec].Contains($k)) { $out.Add("$sec.$k") } }
  }
  return ,$out.ToArray()
}

function Get-DottedValue {
  param($Tree, [string]$Path)
  $cur = $Tree
  foreach ($seg in $Path.Split('.')) {
    if (-not ($cur -is [System.Collections.IDictionary]) -or -not $cur.Contains($seg)) { return $null }
    $cur = $cur[$seg]
  }
  return $cur
}

function Get-T3Version {
  param([string]$ExePath)
  if ([string]::IsNullOrWhiteSpace($ExePath)) { return $null }
  $res = Invoke-NativeCapture -Exe $ExePath -Arguments @('--version')
  if ($res.exitCode -ne 0) { return $null }
  return Parse-VersionString $res.output.Trim()
}

function New-PolicyJson {
  param($BaselineObj, $ProfileSpecObj, [string]$OrgName)
  $obj = [ordered]@{
    schemaVersion = [int]$BaselineObj.policySchemaVersion
    organization  = $OrgName
    limits        = $ProfileSpecObj['limits']
  }
  if ($ProfileSpecObj.Contains('settings') -and $ProfileSpecObj['settings'] -and $ProfileSpecObj['settings'].Count -gt 0) {
    $obj['settings'] = $ProfileSpecObj['settings']
  }
  return (($obj | ConvertTo-Json -Depth 10) + "`n")
}

function Compare-DeepSubset {
  param($Actual, $Expected, [string]$Prefix = '')
  $mismatches = New-Object System.Collections.Generic.List[string]
  if ($Expected -is [System.Collections.IDictionary]) {
    $actDict = ConvertTo-Hashtable $Actual
    if ($null -eq $actDict) { $actDict = [ordered]@{} }  # report each missing key by name
    if (-not ($actDict -is [System.Collections.IDictionary])) {
      $mismatches.Add("$($Prefix): expected object")
      return ,$mismatches.ToArray()
    }
    foreach ($k in $Expected.Keys) {
      $p = if ($Prefix) { "$Prefix.$k" } else { "$k" }
      if (-not $actDict.Contains($k)) {
        $mismatches.Add("$($p): missing")
      } else {
        foreach ($m in (Compare-DeepSubset -Actual $actDict[$k] -Expected $Expected[$k] -Prefix $p)) {
          $mismatches.Add($m)
        }
      }
    }
    return ,$mismatches.ToArray()
  }
  if ($null -eq $Actual -or $Actual.GetType().FullName -ne $Expected.GetType().FullName -or $Actual -ne $Expected) {
    $mismatches.Add("$($Prefix): expected '$Expected', got '$Actual'")
  }
  return ,$mismatches.ToArray()
}

function Invoke-NativeCapture {
  param([Parameter(Mandatory = $true)][string]$Exe, [string[]]$Arguments = @())
  $prev = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    $output = & $Exe @Arguments 2>&1 | Out-String
    $code = $LASTEXITCODE
    return [ordered]@{ exitCode = $code; output = $output }
  } catch {
    return [ordered]@{ exitCode = 127; output = $_.Exception.Message }
  } finally {
    $ErrorActionPreference = $prev
  }
}

$script:PolicyCheckTimeoutSec = 60

function Invoke-PolicyCheck {
  # Run 't3 policy check FILE' with a timeout. Returns exitCode (124 on timeout, 126 when t3
  # cannot start, 127 when it is not found, $null when no exit code came back) and output.
  param([Parameter(Mandatory = $true)][string]$Exe, [Parameter(Mandatory = $true)][string]$File, [int]$TimeoutSec = $script:PolicyCheckTimeoutSec)
  $quote = { param([string]$a) '"' + ($a -replace '"', '\"') + '"' }
  $argLine = (@('policy', 'check', $File) | ForEach-Object { & $quote $_ }) -join ' '
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $ext = [IO.Path]::GetExtension($Exe).ToLowerInvariant()
  if ($ext -eq '.cmd' -or $ext -eq '.bat') {
    # Batch files run through cmd.exe; /s keeps the outer quotes so paths with spaces work.
    $psi.FileName = if ($env:ComSpec) { $env:ComSpec } else { 'cmd.exe' }
    $psi.Arguments = '/d /s /c "' + (& $quote $Exe) + ' ' + $argLine + '"'
  } else {
    $psi.FileName = $Exe
    $psi.Arguments = $argLine
  }
  $psi.UseShellExecute = $false
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.CreateNoWindow = $true
  try {
    $proc = [System.Diagnostics.Process]::Start($psi)
  } catch {
    $inner = $_.Exception
    while ($inner.InnerException) { $inner = $inner.InnerException }
    $native = if ($inner -is [System.ComponentModel.Win32Exception]) { $inner.NativeErrorCode } else { -1 }
    # ERROR_FILE_NOT_FOUND (2) / ERROR_PATH_NOT_FOUND (3) -> not found; anything else -> could not start.
    $code = if ($native -eq 2 -or $native -eq 3 -or -not (Test-Path -LiteralPath $Exe)) { 127 } else { 126 }
    return [ordered]@{ exitCode = $code; output = $inner.Message }
  }
  $outTask = $proc.StandardOutput.ReadToEndAsync()
  $errTask = $proc.StandardError.ReadToEndAsync()
  if (-not $proc.WaitForExit($TimeoutSec * 1000)) {
    try {
      if ($env:OS -eq 'Windows_NT') { & taskkill.exe /T /F /PID $proc.Id 2>&1 | Out-Null } else { $proc.Kill() }
    } catch { }
    return [ordered]@{ exitCode = 124; output = "timed out after ${TimeoutSec}s" }
  }
  $proc.WaitForExit()
  $code = $null
  try { $code = $proc.ExitCode } catch { $code = $null }
  return [ordered]@{ exitCode = $code; output = ($outTask.Result + $errTask.Result) }
}

function Get-PolicyCheckResult {
  # Same three states as classify_policy_check in audit_lib.py: accepted, rejected, not_run.
  param($ExitCode, [int]$TimeoutSec = $script:PolicyCheckTimeoutSec)
  if ($null -eq $ExitCode) { return [ordered]@{ state = 'not_run'; reason = 't3 returned no exit code' } }
  $c = [int]$ExitCode
  if ($c -eq 0) { return [ordered]@{ state = 'accepted'; reason = 'exit 0' } }
  if ($c -eq 124) { return [ordered]@{ state = 'not_run'; reason = "timed out after ${TimeoutSec}s (exit 124)" } }
  if ($c -eq 126) { return [ordered]@{ state = 'not_run'; reason = 't3 is not executable (exit 126)' } }
  if ($c -eq 127) { return [ordered]@{ state = 'not_run'; reason = 't3 was not found or could not start (exit 127)' } }
  return [ordered]@{ state = 'rejected'; reason = "exit $c" }
}

function Get-PolicyCheckHint {
  param([string]$Reason)
  if ($Reason -like '*timed out*') { return "Check that 't3 --version' answers quickly, then re-run." }
  if ($Reason -like '*not executable*') { return 'Check that the t3 binary can run (permissions, antivirus block) or pass -T3Bin PATH to a working t3, then re-run.' }
  if ($Reason -like '*not found*') { return "Check that the t3 binary exists and starts ('t3 --version'), or pass -T3Bin PATH, then re-run." }
  return "Re-run; if it happens again, check that 't3 --version' works or pass -T3Bin PATH."
}

function Get-FirstLine {
  param([string]$Text)
  $line = @(([string]$Text) -split "`r?`n" | Where-Object { $_.Trim() -ne '' })
  if ($line.Count -eq 0) { return 'no output' }
  # Without t3's log prefix ("[10:07:47.534] ERROR (#2): ").
  $l = ($line[0].Trim() -replace '^\[[0-9:.]+\]\s+', '') -replace '^[A-Z]+ \(#[0-9]+\):\s+', ''
  if ($l.Length -gt 200) { $l = $l.Substring(0, 200) }
  return $l
}

function Test-SamePolicyPath {
  # Whether two policy paths name the same file. On Windows paths are case-insensitive and
  # '/' and '\' are the same separator, so C:\ProgramData\T3Code\policy.json and
  # c:/programdata/t3code/POLICY.json match. Paths in another OS's format (WSL /mnt/c/... vs C:\...)
  # are not translated.
  param([Parameter(Mandatory = $true)][string]$A, [Parameter(Mandatory = $true)][string]$B)
  $onWindows = ($PSVersionTable.PSEdition -eq 'Desktop') -or ($IsWindows -eq $true)
  $norm = {
    param([string]$p)
    $full = [IO.Path]::GetFullPath($p)
    if ($onWindows) { $full = $full.Replace('/', '\') }
    $root = [IO.Path]::GetPathRoot($full)
    if ($full.Length -gt $root.Length) { $full = $full.TrimEnd('\', '/') }
    return $full
  }
  $na = & $norm $A
  $nb = & $norm $B
  $cmp = if ($onWindows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
  return [string]::Equals($na, $nb, $cmp)
}

function Find-T3Binary {
  param([string]$ExplicitBin, [string]$HomeDir)
  $candidates = New-Object System.Collections.Generic.List[string]
  if (-not [string]::IsNullOrWhiteSpace($ExplicitBin)) { $candidates.Add($ExplicitBin) }
  if (-not [string]::IsNullOrWhiteSpace($env:T3_BIN)) { $candidates.Add($env:T3_BIN) }
  $cmd = Get-Command t3 -ErrorAction SilentlyContinue
  if ($cmd) { $candidates.Add($cmd.Source) }
  # Standard Windows CLI launcher installed by T3 Code Desktop: %USERPROFILE%\.t3\bin\t3.cmd
  $candidates.Add((Join-Path $HomeDir 'bin\t3.cmd'))
  $candidates.Add((Join-Path $HomeDir 'bin\t3.exe'))
  $toolsDir = Join-Path $HomeDir 'tools'
  if (Test-Path $toolsDir) {
    Get-ChildItem -Path $toolsDir -Filter 't3*.exe' -Recurse -ErrorAction SilentlyContinue |
      Sort-Object LastWriteTime -Descending |
      ForEach-Object { $candidates.Add($_.FullName) }
  }
  foreach ($c in $candidates) {
    if ($c -and (Test-Path -LiteralPath $c -PathType Leaf)) { return $c }
  }
  return $null
}

function Parse-VersionString {
  param([string]$Raw)
  if ([string]::IsNullOrWhiteSpace($Raw)) { return $null }
  if ($Raw -match '\bv?(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?)\b') { return $Matches[1] }
  return $null
}

function Parse-Subcommands {
  param([string]$HelpText)
  $subs = New-Object System.Collections.Generic.HashSet[string]
  $inSec = $false
  foreach ($line in ($HelpText -split "`r?`n")) {
    if ($line.Trim() -eq 'SUBCOMMANDS') { $inSec = $true; continue }
    if ($inSec) {
      if ([string]::IsNullOrWhiteSpace($line)) { continue }
      if (-not $line.StartsWith(' ')) { break }
      if ($line -match '^\s+([a-zA-Z0-9_-]+)\s{2,}') { [void]$subs.Add($Matches[1]) }
    }
  }
  return @($subs | Sort-Object)
}

function Get-LiveAdmxPolicies {
  param([Parameter(Mandatory = $true)][string]$ExePath)
  $tmpDir = Join-Path ([IO.Path]::GetTempPath()) ("t3-lockdown-tpl-" + [Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
  try {
    $res = Invoke-NativeCapture -Exe $ExePath -Arguments @('policy', 'templates', $tmpDir)
    if ($res.exitCode -ne 0) { return [ordered]@{ policies = $null; error = $res.output.Trim() } }
    $admxPath = Join-Path $tmpDir 'windows\t3code.admx'
    if (-not (Test-Path -LiteralPath $admxPath)) { return [ordered]@{ policies = $null; error = "missing $admxPath" } }
    [xml]$xml = Read-Utf8Text $admxPath
    $nsMgr = New-Object System.Xml.XmlNamespaceManager($xml.NameTable)
    $nsMgr.AddNamespace('p', 'http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions')
    $rawMap = @{}
    foreach ($n in $xml.SelectNodes('//p:policy', $nsMgr)) {
      $pn = $n.GetAttribute('name')
      if ([string]::IsNullOrEmpty($pn)) { continue }
      $elems = New-Object System.Collections.Generic.HashSet[string]
      if ($rawMap.ContainsKey($pn)) {
        foreach ($existing in $rawMap[$pn]) { [void]$elems.Add($existing) }
      }
      foreach ($e in $n.SelectNodes('./p:elements/*', $nsMgr)) {
        $eid = $e.GetAttribute('id')
        if (-not [string]::IsNullOrEmpty($eid)) { [void]$elems.Add($eid) }
      }
      $rawMap[$pn] = @($elems | Sort-Object)
    }
    $map = [ordered]@{}
    foreach ($name in ($rawMap.Keys | Sort-Object)) {
      $map[$name] = $rawMap[$name]
    }
    return [ordered]@{ policies = $map; error = $null }
  } catch {
    return [ordered]@{ policies = $null; error = $_.Exception.Message }
  } finally {
    Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}

function Get-T3Snapshot {
  param([Parameter(Mandatory = $true)][string]$ExePath)
  $vRes = Invoke-NativeCapture -Exe $ExePath -Arguments @('--version')
  $rawVer = if ($vRes.exitCode -eq 0) { $vRes.output.Trim() } else { '' }
  $hRes = Invoke-NativeCapture -Exe $ExePath -Arguments @('--help')
  $phRes = Invoke-NativeCapture -Exe $ExePath -Arguments @('policy', '--help')
  $admx = Get-LiveAdmxPolicies -ExePath $ExePath
  return [ordered]@{
    t3Binary          = $ExePath
    rawVersion        = $rawVer
    version           = Parse-VersionString $rawVer
    admxPolicies      = $admx.policies
    admxError         = $admx.error
    cliSubcommands    = if ($hRes.exitCode -eq 0) { Parse-Subcommands $hRes.output } else { $null }
    policySubcommands = if ($phRes.exitCode -eq 0) { Parse-Subcommands $phRes.output } else { $null }
  }
}

function Compute-Drift {
  param($BaselineObj, $Snap, [string]$RunningVersion)
  $audited = @($BaselineObj.auditedVersions)
  # Compare against the surfaces this installed version is expected to have (see `introducedIn`).
  $BaselineObj = Get-BaselineForVersion -BaselineObj $BaselineObj -Version $Snap.version
  $verDrift = New-Object System.Collections.Generic.List[string]
  if ($Snap.version -and ($audited -notcontains $Snap.version)) { $verDrift.Add("installed=$($Snap.version)") }
  if ($RunningVersion -and ($audited -notcontains $RunningVersion)) { $verDrift.Add("running=$RunningVersion") }

  $baseAdmx = ConvertTo-Hashtable $BaselineObj.admxPolicies
  $liveAdmx = $Snap.admxPolicies
  $addedPol = [ordered]@{}
  $removedPol = [ordered]@{}
  $addedElem = [ordered]@{}
  $removedElem = [ordered]@{}

  if ($null -ne $liveAdmx) {
    foreach ($k in $liveAdmx.Keys) {
      if (-not $baseAdmx.Contains($k)) {
        $addedPol[$k] = $liveAdmx[$k]
      } else {
        $ae = @($liveAdmx[$k] | Where-Object { $baseAdmx[$k] -notcontains $_ } | Sort-Object)
        $re = @($baseAdmx[$k] | Where-Object { $liveAdmx[$k] -notcontains $_ } | Sort-Object)
        if ($ae.Count -gt 0) { $addedElem[$k] = $ae }
        if ($re.Count -gt 0) { $removedElem[$k] = $re }
      }
    }
    foreach ($k in $baseAdmx.Keys) {
      if (-not $liveAdmx.Contains($k)) { $removedPol[$k] = $baseAdmx[$k] }
    }
  }

  $baseCli = @($BaselineObj.cliSubcommands)
  $cliAdded = @(if ($null -ne $Snap.cliSubcommands) { $Snap.cliSubcommands | Where-Object { $baseCli -notcontains $_ } | Sort-Object })
  $basePolCli = @($BaselineObj.policySubcommands)
  $polCliAdded = @(if ($null -ne $Snap.policySubcommands) { $Snap.policySubcommands | Where-Object { $basePolCli -notcontains $_ } | Sort-Object })

  $schemaChanged = ($addedPol.Count -gt 0) -or ($removedPol.Count -gt 0) -or ($addedElem.Count -gt 0) -or ($removedElem.Count -gt 0)
  $cliChanged = (@($cliAdded).Count -gt 0) -or (@($polCliAdded).Count -gt 0)
  $detected = ($verDrift.Count -gt 0) -or $schemaChanged -or $cliChanged

  return [ordered]@{
    auditedVersions        = $audited
    installedVersion       = $Snap.version
    runningVersion         = $RunningVersion
    versionDrift           = @($verDrift.ToArray())
    schemaChanged          = $schemaChanged
    cliChanged             = $cliChanged
    addedPolicies          = $addedPol
    removedPolicies        = $removedPol
    addedElements          = $addedElem
    removedElements        = $removedElem
    addedCliSubcommands    = $cliAdded
    addedPolicySubcommands = $polCliAdded
    detected               = $detected
  }
}
