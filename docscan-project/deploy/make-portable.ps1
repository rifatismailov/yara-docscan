# DocScan portable: the folder DocScan\ on a USB stick, made from this package - nothing is installed on a PC.
#
#   .\make-portable.ps1 -Target E:\DocScan -Rules <DocScan-rules-bundle.zip: path or URL>
#
# The folder: docscan.exe (= watcher\docscan-watcher.exe, it starts in portable mode by its name), bin\ (yara64,
# yarac64, VC++ runtime), rules\ (the signed rules bundle, checked and installed by docscan-updater - stored
# encrypted, an antivirus does not flag the stick), README.txt. A folder made earlier is updated: program and
# rules replaced, results\ kept.
#
# Then, on any PC (PowerShell; as administrator to disarm in other users' profiles):
#   E:\DocScan\docscan.exe -ScanDocs -Detect        documents on all local disks, report only
#   E:\DocScan\docscan.exe -ScanDocs -Disarm        + disarm, the originals go to quarantine\ on the stick
#   E:\DocScan\docscan.exe -ScanPath C:\Users\x\Downloads -Detect
# Results: E:\DocScan\results\<PC>_<date-time>\report.txt, report.json, scan.log, quarantine\, macros\
# (docscan-project/DOCSCAN.md#portable)
param(
  [Parameter(Mandatory = $true)] [string] $Target,
  [Parameter(Mandatory = $true)] [string] $Rules
)
$ErrorActionPreference = "Stop"
$Pkg = $PSScriptRoot
function Fail($m) { Write-Host "ERROR: $m" -ForegroundColor Red; exit 1 }
function Step($m) { Write-Host "== $m" -ForegroundColor Cyan }

# --- 1. package integrity (the files that go to the stick) ---
Step "checking the package"
$sums = Join-Path $Pkg "SHA256SUMS.txt"
if (-not (Test-Path $sums)) { Fail "SHA256SUMS.txt is missing - run this script from an unpacked DocScan package" }
$bad = @()
foreach ($l in Get-Content $sums) {
  if ($l -notmatch '^([0-9a-f]{64})\s+(.+)$') { continue }
  $sum = $Matches[1]; $rel = $Matches[2]   # the next -notmatch overwrites $Matches
  if ($rel -notmatch '^(bin\\|watcher\\docscan-watcher\.exe$|updater\\docscan-updater\.exe$|VERSION\.txt$)') { continue }
  $f = Join-Path $Pkg $rel
  if (-not (Test-Path -LiteralPath $f)) { $bad += "missing: $rel"; continue }
  if ((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLower() -ne $sum) { $bad += "modified: $rel" }
}
if ($bad.Count) { $bad | % { Write-Host "  $_" -ForegroundColor Red }; Fail "the package is damaged or modified" }
foreach ($f in "bin\yara64.exe", "watcher\docscan-watcher.exe", "updater\docscan-updater.exe") {
  if (-not (Test-Path (Join-Path $Pkg $f))) { Fail "$f is missing in the package" }
}

# --- 2. program ---
$Target = [IO.Path]::GetFullPath($Target)
Step "program -> $Target"
if (Get-Process docscan -EA SilentlyContinue | ? { $_.Path -like "$Target\*" }) { Fail "docscan.exe from $Target is running - wait for the scan to end" }
New-Item -ItemType Directory -Force "$Target\bin" | Out-Null
Remove-Item "$Target\bin\*" -Force -Recurse -EA SilentlyContinue
Copy-Item "$Pkg\bin\*" "$Target\bin\" -Recurse
Copy-Item "$Pkg\watcher\docscan-watcher.exe" "$Target\docscan.exe" -Force
Copy-Item "$Pkg\VERSION.txt" "$Target\VERSION.txt" -Force

# --- 3. rules: the signed bundle, checked and installed by docscan-updater (stored encrypted) ---
$tmp = Join-Path $env:TEMP ("docscan-portable-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force $tmp | Out-Null
try {
  $rb = $Rules
  if ($Rules -match '^https?://') {
    Step "rules: downloading $Rules"
    $rb = Join-Path $tmp "DocScan-rules-bundle.zip"
    try { Invoke-WebRequest -UseBasicParsing $Rules -OutFile $rb } catch { Fail "could not download $Rules - $($_.Exception.Message)" }
  }
  Step "rules: $rb (signature checked)"
  $upd = "$Pkg\updater\docscan-updater.exe"
  $eap = $ErrorActionPreference; $ErrorActionPreference = "Continue"
  $o = & $upd -InstallDir $Target -DataDir "$tmp\data" -InstallRules $rb 2>&1 | % { "$_" }
  $rc = $LASTEXITCODE
  if ($rc -eq 0) { $o2 = & $upd -EncryptOld -InstallDir $Target -DataDir "$tmp\data" 2>&1 | % { "$_" }; $rc2 = $LASTEXITCODE }
  $ErrorActionPreference = $eap
  if ($rc -ne 0) { Fail "the rules bundle was not installed: $($o -join ' ')" }
  if ($rc2 -ne 0) { Fail "the rules are not all encrypted: $($o2 -join ' ')" }
  Write-Host "  $($o -join ' ')"
} finally { Remove-Item $tmp -Recurse -Force -EA SilentlyContinue }
Remove-Item "$Target\rules.prev" -Recurse -Force -EA SilentlyContinue

# --- 4. self-test: the engine starts and reads the encrypted rules ---
Step "self-test"
$probe = Join-Path $Target "probe.txt"
"probe" | Set-Content $probe
$eap = $ErrorActionPreference; $ErrorActionPreference = "Continue"
$t = & "$Target\bin\yara64.exe" -w --docscan-json "$Target\rules\docscan-index.yar" $probe 2>&1 | % { "$_" }
$trc = $LASTEXITCODE; $ErrorActionPreference = $eap
Remove-Item $probe -EA SilentlyContinue
if ($trc -ne 0 -or ($t -match '(?i)error')) { Fail "yara64 does not read the rules: $(($t | Select -First 3) -join ' | ')" }

@"
DocScan portable - перевірка документів на ПК з флешки, на ПК нічого не встановлюється.

PowerShell (для знешкодження в профілях інших користувачів - від імені адміністратора):

  & "$Target\docscan.exe" -ScanDocs -Detect          документи на всіх локальних дисках, лише виявлення
  & "$Target\docscan.exe" -ScanDocs -Disarm          виявлення + знешкодження (оригінали - у quarantine\ на флешці)
  & "$Target\docscan.exe" -ScanPath C:\Users\x\Downloads -Detect     тека / файл / не системний диск
  & "$Target\docscan.exe" -Decrypt <файл з quarantine\ або macros\> -Out <куди>   розшифрувати збережене

Результати: results\<ПК>_<дата-час>\ - report.txt (для людини), report.json, scan.log, quarantine\, macros\.
Карантин, код макросів і правила зберігаються зашифрованими - антивірус флешку не чіпає.
Ctrl+C - зупинити скан (звіт про перевірене буде). Код виходу: 0 - загроз немає, 3 - є загрози, 4 - зупинено, 1 - помилка.
"@ | Set-Content "$Target\README.txt" -Encoding UTF8

Write-Host ""
Write-Host "DocScan portable is ready: $Target" -ForegroundColor Green
Write-Host "  & `"$Target\docscan.exe`" -ScanDocs -Detect"
