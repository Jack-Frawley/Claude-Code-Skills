#!/usr/bin/env pwsh
# scan_ps.ps1 — Censor Stage-2 for PowerShell. Runs PSScriptAnalyzer (security +
# quality rules) over a path. Read-only static analysis; never executes the target.
#
# Usage: pwsh -NoProfile -File scan_ps.ps1 -Path <dir-or-file> [-Json <out.json>] [-TrustSourceIgnores]
# -TrustSourceIgnores honours the suppressions written in the scripts, for owners.
# scan_results.py decides which files are PowerShell scripts; this needs Python 3.9+.
# The JSON holds "results" and "scanned", the names of the scripts that were read. Neither it nor the
# output here repeats what the analyzer says of a line, because that can quote the script, and with it a secret.
# Exit: 0 everything was scanned, 2 bad usage, 3 PSScriptAnalyzer not installed,
# 4 not everything was scanned, or the JSON could not be written
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$Path,
  [string]$Json,
  [switch]$TrustSourceIgnores,
  [Parameter(ValueFromRemainingArguments, DontShow)][string[]]$Unknown
)
$ErrorActionPreference = 'Stop'

# As arg_name in common.sh: an address with a login can stick to an argument that is not known.
if ($Unknown) {
  $name = if ($Unknown[0].StartsWith('-')) { $Unknown[0] -creplace '[^A-Za-z0-9-][\s\S]*' } else { 'one more address or value' }
  Write-Host "scan_ps.ps1: unknown argument: $name"
  exit 2
}

# As full_source in common.sh: where a path really is, with every link on the way followed. One
# step at a time, so that a link to a share is seen before anything looks at the share.
function Get-RealPath([string]$Full) {
  for ($turn = 0; $turn -lt 40; $turn++) {
    $at = [IO.Path]::GetPathRoot($Full)
    if ($IsWindows -and $at -match '^[\\/]{2}') { return $Full }
    $parts = @($Full.Substring($at.Length) -split '[\\/]' -ne '')
    $next = $null
    for ($i = 0; $i -lt $parts.Count; $i++) {
      $item = [IO.DirectoryInfo]::new([IO.Path]::Combine($at, $parts[$i]))
      if ($item.LinkTarget) {
        $next = [IO.Path]::GetFullPath($item.LinkTarget, $at)
        foreach ($part in $parts | Select-Object -Skip ($i + 1)) { $next = [IO.Path]::Combine($next, $part) }
        break
      }
      $at = $item.FullName
    }
    if (-not $next) { return $at }
    $Full = $next
  }
  throw "too many links: $Full"
}

# As refuse_network in common.sh, and before anything touches the path.
if ($IsWindows) {
  $given = try { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path) } catch { $Path }
  $real = try { Get-RealPath $given } catch { $given }
  if ("$Path" -match '^[\\/]{2}' -or $given -match '^[\\/]{2}' -or $real -match '^[\\/]{2}') {
    Write-Host "scan_ps.ps1: the source is on a network path, which the scanners do not read: copy the source to a local disk first, or, if that is not possible, try a mapped drive letter (not tested): $Path"
    exit 2
  }
}

if (-not (Test-Path -LiteralPath $Path)) { Write-Host "scan_ps.ps1: path not found: $Path"; exit 2 }

# A text that can hold names or code of the audited project, on one line. It must not steer the
# terminal, or give a command to a build server: "::" at the start, or "##[" anywhere.
function Get-Shown([string]$Text) {
  if ($Text -notmatch '[\p{C}\p{Zl}\p{Zp}]|^\s*::|##') { return $Text }
  (ConvertTo-Json -InputObject $Text -Compress -EscapeHandling EscapeNonAscii).Replace('##', '#\u0023')
}

if ($Json -and (Get-Item -LiteralPath $Json -Force -ErrorAction SilentlyContinue).LinkType -eq 'SymbolicLink') {
  Write-Host "scan_ps.ps1: the output file is a link; refusing to write through it: $Json"
  exit 2
}

# An old report must not pass for a new one.
if ($Json -and (Test-Path -LiteralPath $Json -PathType Leaf)) { Clear-Content -LiteralPath $Json }

$python = $null
foreach ($candidate in 'python3', 'python') {
  $command = Get-Command $candidate -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
  if (-not $command) { continue }
  try { & $command.Source -I -c 'import sys; sys.exit(sys.version_info < (3, 9))' *> $null } catch { continue }
  if ($LASTEXITCODE -eq 0) { $python = $command.Source; break }
}
$names = $null
if ($python) {
  $listed = & $python -I (Join-Path $PSScriptRoot 'scan_results.py') scripts --tool PSScriptAnalyzer --source $Path --form json
  if ($LASTEXITCODE -eq 0) { $names = @($listed | ConvertFrom-Json) }
}
if ($null -eq $names) {
  Write-Host "scan_ps.ps1: the PowerShell scripts could not be listed (this needs Python 3.9+). They were NOT checked."
  exit 4
}
if (-not $names) {
  Write-Host "scan_ps.ps1: no PowerShell scripts under $Path - nothing to scan."
  exit 0
}

if (-not (Get-Module -ListAvailable -Name PSScriptAnalyzer)) {
  Write-Host "scan_ps.ps1: PSScriptAnalyzer not installed - PowerShell scan skipped. $($names.Count) script(s) were not read."
  Write-Host "  install: Install-Module PSScriptAnalyzer -Scope CurrentUser -Force"
  Write-Host "  (Censor still runs its other stages + the LLM review; coverage note will say so.)"
  exit 3
}
Import-Module PSScriptAnalyzer -ErrorAction Stop

# The built-in rules that map to the security baseline. The analyzer runs its full
# Error/Warning set; these get a [SECURITY] tag and sort to the top. A rule on neither list,
# such as one of a later version, is tagged [REVIEW] and needs an answer like these.
$securityRules = @(
  'PSAvoidUsingPlainTextForPassword',
  'PSAvoidUsingConvertToSecureStringWithPlainText',
  'PSUsePSCredentialType',
  'PSAvoidUsingUsernameAndPasswordParams',
  'PSAvoidUsingAllowUnencryptedAuthentication',
  'PSAvoidUsingInvokeExpression',
  'PSAvoidUsingComputerNameHardcoded',
  'PSAvoidUsingBrokenHashAlgorithms',
  'PSUseConstrainedLanguageMode'
)
# Style, correctness and compatibility: only counted. Checked against PSScriptAnalyzer 1.25.0.
$styleRules = -split @'
PSAlignAssignmentStatement PSAvoidAssignmentToAutomaticVariable PSAvoidDefaultValueForMandatoryParameter
PSAvoidDefaultValueSwitchParameter PSAvoidExclaimOperator PSAvoidGlobalAliases PSAvoidGlobalFunctions PSAvoidGlobalVars
PSAvoidInvokingEmptyMembers PSAvoidLongLines PSAvoidMultipleTypeAttributes PSAvoidNullOrEmptyHelpMessageAttribute
PSAvoidOverwritingBuiltInCmdlets PSAvoidReservedWordsAsFunctionNames PSAvoidSemicolonsAsLineTerminators
PSAvoidShouldContinueWithoutForce PSAvoidTrailingWhitespace PSAvoidUsingCmdletAliases PSAvoidUsingDeprecatedManifestFields
PSAvoidUsingDoubleQuotesForConstantString PSAvoidUsingEmptyCatchBlock PSAvoidUsingPositionalParameters PSAvoidUsingWMICmdlet
PSAvoidUsingWriteHost PSDSCDscExamplesPresent PSDSCDscTestsPresent PSDSCReturnCorrectTypesForDSCFunctions
PSDSCStandardDSCFunctionsInResource PSDSCUseIdenticalMandatoryParametersForDSC PSDSCUseIdenticalParametersForDSC
PSDSCUseVerboseMessageInDSCResource PSMisleadingBacktick PSMissingModuleManifestField PSPlaceCloseBrace PSPlaceOpenBrace
PSPossibleIncorrectComparisonWithNull PSPossibleIncorrectUsageOfAssignmentOperator PSPossibleIncorrectUsageOfRedirectionOperator
PSProvideCommentHelp PSReservedCmdletChar PSReservedParams PSReviewUnusedParameter PSShouldProcess PSUseApprovedVerbs
PSUseBOMForUnicodeEncodedFile PSUseCmdletCorrectly PSUseCompatibleCmdlets PSUseCompatibleCommands PSUseCompatibleSyntax
PSUseCompatibleTypes PSUseConsistentIndentation PSUseConsistentParameterSetName PSUseConsistentParametersKind
PSUseConsistentWhitespace PSUseCorrectCasing PSUseDeclaredVarsMoreThanAssignments PSUseLiteralInitializerForHashtable
PSUseOutputTypeCorrectly PSUseProcessBlockForPipelineCommand PSUseShouldProcessForStateChangingFunctions
PSUseSingleValueFromPipelineParameter PSUseSingularNouns PSUseSupportsShouldProcess PSUseToExportFieldsInManifest
PSUseUsingScopeModifierInNewRunspaces PSUseUTF8EncodingForHelpFile
'@
function Get-Kind([string]$Rule) {
  if ($securityRules -contains $Rule) { 'security' } elseif ($styleRules -contains $Rule) { 'style' } else { 'unknown' }
}

Write-Host "Running PSScriptAnalyzer against $($names.Count) script(s) under: $Path"
if ($TrustSourceIgnores) {
  Write-Host "scan_ps.ps1: -TrustSourceIgnores is ON: suppressions in the scripts are honoured."
}
$source = Get-RealPath (Resolve-Path -LiteralPath $Path).ProviderPath
$folder = if (Test-Path -LiteralPath $source -PathType Container) { $source } else { Split-Path -LiteralPath $source }
$results = [Collections.Generic.List[object]]::new()
$scanned = [Collections.Generic.List[string]]::new()
$failed = [Collections.Generic.List[object]]::new()
foreach ($name in $names) {
  $full = [IO.Path]::GetFullPath([IO.Path]::Combine($folder, $name))
  # -Settings: without it the analyzer loads PSScriptAnalyzerSettings.psd1 from the audited
  # project, and that file can name a module of the project's own to run.
  # The analyzer looks commands up in parallel, and that sometimes reports an error of its own
  # which is gone the next time. An error about a file comes back every time.
  foreach ($try in 1..3) {
    $failures = $null; $found = @()
    try {
      $found = @(Invoke-ScriptAnalyzer -Path ([WildcardPattern]::Escape($full)) -Settings @{} -Severity Error, Warning, ParseError -IncludeSuppressed:(-not $TrustSourceIgnores) -ErrorAction SilentlyContinue -ErrorVariable failures)
    } catch { $failures = @($_) }
    if (-not $failures) { break }
  }
  foreach ($r in $found) {
    $results.Add([pscustomobject]@{ RuleName = $r.RuleName; Severity = $r.Severity; ScriptName = $r.ScriptName
      ScriptPath = $full; Line = $r.Line; kind = Get-Kind $r.RuleName; Name = $name })
  }
  if (-not $failures) { $scanned.Add($name); continue }
  # A failure is an entry too, so that the report never looks complete.
  $failed.Add([pscustomobject]@{ RuleName = 'NotChecked'; Severity = 3; ScriptName = Split-Path $name -Leaf
    ScriptPath = $full; Line = $null; kind = 'unknown'; Name = $name; Why = @($failures)[0].Exception.GetType().Name })
}
$unparsed = @($results | Where-Object { "$($_.Severity)" -eq 'ParseError' } | ForEach-Object Name | Sort-Object -Unique)
if ($unparsed) {
  Write-Host "scan_ps.ps1: $($unparsed.Count) script(s) could not be parsed, so they were checked only in part:"
  $unparsed | Select-Object -First 20 | ForEach-Object { Write-Host "  $(Get-Shown $_)" }
}
if ($failed.Count) {
  Write-Host "scan_ps.ps1: $($failed.Count) script(s) were NOT checked, because PSScriptAnalyzer reported an error:"
  $failed | Select-Object -First 20 | ForEach-Object { Write-Host "  $(Get-Shown $_.Name): $($_.Why)" }
}

if ($failed.Count -and -not $results.Count) {
  Write-Host "  No findings, but this is not a clean result."
} elseif (-not $results.Count) {
  Write-Host "  [OK] No PSScriptAnalyzer Error/Warning findings."
} else {
  $about = @{}   # what each rule is for, in the analyzer's own words
  foreach ($rule in Get-ScriptAnalyzerRule) { $about[$rule.RuleName] = $rule.CommonName }
  $sorted = $results | Sort-Object @{ Expression = { @('security', 'unknown', 'style').IndexOf($_.kind) } }, Severity
  foreach ($r in $sorted) {
    $tag = @{ security = '[SECURITY]'; unknown = '[REVIEW]  '; style = '[quality] ' }[$r.kind]
    $what = if ($about["$($r.RuleName)"]) { " - $($about["$($r.RuleName)"])" }
    "{0} {1,-7} {2}:{3}  {4}{5}" -f $tag, $r.Severity, (Get-Shown $r.Name), $r.Line, $r.RuleName, $what
  }
}

if ($Json) {
  $out = [ordered]@{
    results = @(@($results) + @($failed) | Select-Object RuleName, Severity, ScriptName, ScriptPath, Line, kind)
    scanned = @($scanned)
  }
  try {
    ConvertTo-Json -InputObject $out -Depth 4 | Set-Content -LiteralPath $Json
  } catch {
    Write-Host "scan_ps.ps1: the JSON could not be written: $Json"
    exit 4
  }
  Write-Host "JSON written to: $Json"
}
if ($failed.Count -or $unparsed) { exit 4 }
exit 0
