# DocScan CI - install smoke test on a test stand (cirun stand, step "install"): the package of this commit is
# installed the way a PC gets it (install.ps1, Windows service DocScanWatcher as SYSTEM, the Go watcher), a few samples are
# dropped into a test inbox, the watcher must write a record with the expected verdict for each of them, then
# DocScan is removed again (uninstall.ps1 -Purge). Detect-only: the samples are not changed.
#   install_smoke.ps1 -Package C:\ci\dist\DocScan-<version>.zip -Repo C:\ci\yara [-Work C:\ci\smoke]
# Exit code 0 = every sample has its record and verdict; the report is printed.

param(
  [Parameter(Mandatory = $true)][string]$Package,
  [Parameter(Mandatory = $true)][string]$Repo,
  [string]$Work = "C:\ci\smoke",
  [string]$Rules = "",            # rules bundle of the run (DocScan-rules-bundle.zip) -> install.ps1 -Rules, as on a PC
  [int]$TimeoutSec = 240
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
function Fail($m) { Write-Host "FAIL: $m"; $script:failed = $true }
$failed = $false
$inbox = "$Work\inbox"
$samples = @("macro_suspicious.docm", "altchunk.docx", "archive_clean.zip", "lnk_remote_exec.lnk")
$results = "$env:ProgramData\DocScan\results\docscan-results.json"

# expected verdicts (column 2 of expected-verdicts.tsv)
$expected = @{}
foreach ($l in Get-Content "$Repo\docscan-project\ci\expected-verdicts.tsv") {
  if ($l -match '^#') { continue }
  $f = $l -split "`t"
  if ($f.Count -ge 2) { $expected[$f[0]] = $f[1] }
}

Remove-Item $Work -Recurse -Force -EA SilentlyContinue
New-Item -ItemType Directory -Force "$Work\pkg", $inbox | Out-Null
Expand-Archive $Package "$Work\pkg" -Force
# the unpacked package against its SHA256SUMS.txt: right after unpacking and again before make-portable.ps1 (which
# checks the same) - a difference says WHEN a file changed (unpacking / something on the stand during the run)
function Test-PkgSums($when) {
  $bad = @()
  foreach ($l in Get-Content "$Work\pkg\SHA256SUMS.txt") {
    if ($l -notmatch '^([0-9a-f]{64})\s+(.+)$') { continue }
    $f = Join-Path "$Work\pkg" $Matches[2]
    if (-not (Test-Path -LiteralPath $f)) { $bad += "missing $($Matches[2])"; continue }
    $h = (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLower()
    if ($h -ne $Matches[1]) { $i = Get-Item -LiteralPath $f; $bad += "$($Matches[2]) $h $($i.Length) bytes, written $($i.LastWriteTime.ToString('s'))" }
  }
  if ($bad.Count) { Fail "package ${when}: files differ from SHA256SUMS.txt: $($bad -join ' | ')" } else { "package ${when}: all files match SHA256SUMS.txt" }
}
Test-PkgSums "after unpacking"
"package: " + (Get-Content "$Work\pkg\VERSION.txt" -TotalCount 1)

# exceptions of the organisation: our own program is not scanned (sha256); any other file goes to the YARA rules.
# The black list was removed (v1.0.11): -Blacklist of an older install is still accepted (ignored), an old
# blacklist.json left on the PC is deleted by install.ps1
$lst = "$inbox\lists"; New-Item -ItemType Directory -Force $lst | Out-Null
$ownApp = "$Work\own-app.exe"; [IO.File]::WriteAllText($ownApp, "our own program " + [guid]::NewGuid())
$hOwn = (Get-FileHash $ownApp).Hash.ToLower()
$wl = "$Work\whitelist.json"; $bl = "$Work\blacklist.json"
[IO.File]::WriteAllText($wl, (@{ schema = 1; entries = @(@{ sha256 = $hOwn; comment = "smoke: own app" }) } | ConvertTo-Json -Depth 5))
[IO.File]::WriteAllText($bl, '{"schema": 1, "entries": [{"path": "C:\\Users\\*\\Downloads\\*.exe"}]}')
$badList = "$Work\bad-list.json"; [IO.File]::WriteAllText($badList, '{"schema": 1, "entries": [{"path": "%USERPROFILE%\\Downloads\\*.exe"}]}')
# the organisation's list mirror (a local folder here): a new org key, the white list signed with it
$du = "$Work\pkg\updater\docscan-updater.exe"
$orgDir = "$Work\orglists"; New-Item -ItemType Directory -Force $orgDir | Out-Null
$keyOut = & $du -NewListKey -Out "$Work\org-lists.key" 2>&1 | % { "$_" }
$orgPub = @($keyOut | ? { $_ -match '^ed25519:' })[0]
if (-not $orgPub) { Fail "-NewListKey printed no public key: $keyOut" }
Copy-Item $wl "$orgDir\whitelist.json"
$signOut = & $du -SignList "$orgDir\whitelist.json" -Key "$Work\org-lists.key" 2>&1 | % { "$_" }
if ($LASTEXITCODE) { Fail "-SignList: $signOut" } else { "org lists: $signOut" }

# a clean stand: any DocScan left on it (an interrupted run, a manual install with its own updater, rules, lists) is
# removed first - the run tests a fresh install of ITS package, nothing else
& powershell -NoProfile -ExecutionPolicy Bypass -File "$Repo\docscan-project\ci\clean_docscan.ps1" 2>&1 | % { "  $_" }
# a black list left by an older version: install.ps1 must delete it
New-Item -ItemType Directory -Force "$env:ProgramData\DocScan\lists" | Out-Null
Copy-Item $bl "$env:ProgramData\DocScan\lists\blacklist.json"
# install on the clean machine; watch only the test inbox. Updates: mode marker - the update
# service runs (checked below) but does nothing without a marker; github would "update" this CI build (no vX.Y.Z)
# to the latest release in the middle of the test
# the update config comes as one ready updater.json (-UpdateConfig, the way an organisation sets its mirror and keys)
$ucfg = "$Work\updater-org.json"
[IO.File]::WriteAllText($ucfg, (@{ mode = "marker"; lists = @{ url = $orgDir; public_keys = @($orgPub) } } | ConvertTo-Json -Depth 4))
# web sign-in: only an administrator, only from that administrator's own Windows session. Two temporary local
# accounts of this stand: docscan-sm-adm (Administrators: signs in from its own session - a scheduled task, UAC
# filtered token like a browser) and docscan-sm-none (not an administrator: refused). Removed at the end.
$smokePw = "Ds1!" + [guid]::NewGuid().ToString("N")
$smokeNames = @("docscan-sm-adm", "docscan-sm-none")
$smokeUsers = $smokeNames   # empty - not created (the web sign-in check then fails)
# (New-LocalUser, not net user: net asks Y/N for a password over 14 characters and would hang under WinRM)
function Remove-SmokeUsers { foreach ($n in $smokeNames) { Remove-LocalUser -Name $n -EA SilentlyContinue } }
Remove-SmokeUsers
try {
  $sp = ConvertTo-SecureString $smokePw -AsPlainText -Force
  foreach ($n in $smokeNames) { New-LocalUser -Name $n -Password $sp -Description "DocScan CI smoke test (temporary)" -PasswordNeverExpires -AccountNeverExpires -EA Stop | Out-Null }
  # like real accounts: all in Users (New-LocalUser adds to no group), one also in Administrators (SIDs: any language)
  foreach ($n in $smokeNames) { Add-LocalGroupMember -SID "S-1-5-32-545" -Member $n -EA Stop }
  Add-LocalGroupMember -SID "S-1-5-32-544" -Member "docscan-sm-adm" -EA Stop
} catch { "  temporary accounts: $($_.Exception.Message)"; $smokeUsers = @() }
& powershell -NoProfile -ExecutionPolicy Bypass -Command "& '$Work\pkg\install.ps1' -WatchPath '$inbox' -NoWazuhConfig -DetectOnly -UpdateConfig '$ucfg' -Whitelist '$wl' -Blacklist '$bl'$(if ($Rules) { " -Rules '$Rules'" })" 2>&1 | % { "  $_" }
if ($LASTEXITCODE) { Remove-SmokeUsers; "FAIL: install.ps1 exit $LASTEXITCODE"; exit 1 }
# the watcher is the Windows service DocScanWatcher: automatic, LocalSystem, restart after a failure, the Go exe
$sv = Get-CimInstance Win32_Service -Filter "Name='DocScanWatcher'"
if (-not $sv) { Fail "no service DocScanWatcher" }
"service: " + $sv.State + ", start " + $sv.StartMode + ", account " + $sv.StartName + ", runs " + $sv.PathName.Substring(0, [Math]::Min(80, $sv.PathName.Length))
if ($sv.PathName -notlike '"*docscan-watcher.exe"*') { Fail "the service does not run the Go watcher" }
if ($sv.StartMode -ne "Auto" -or $sv.StartName -ne "LocalSystem") { Fail "the service must start automatically as LocalSystem" }
$fa = (sc.exe qfailure DocScanWatcher) -join " "
if ($fa -notmatch "RESTART") { Fail "no restart-on-failure actions: $fa" }
if (Get-ScheduledTask "DocScan Watcher" -EA SilentlyContinue) { Fail "the old scheduled task 'DocScan Watcher' is still there" }
# the update service: running, its config, install.json for -Reuse, the package kept for a rollback (release builds)
$us = Get-CimInstance Win32_Service -Filter "Name='DocScanUpdater'"
if (-not $us) { Fail "no service DocScanUpdater" }
else {
  "updater: " + $us.State + ", start " + $us.StartMode + ", account " + $us.StartName
  if ($us.State -ne "Running" -or $us.StartMode -ne "Auto" -or $us.StartName -ne "LocalSystem") { Fail "DocScanUpdater must run automatically as LocalSystem" }
}
$uc = "$env:ProgramData\DocScan\update\updater.json"
if (-not (Test-Path $uc)) { Fail "no $uc" } else {
  $uo = Get-Content $uc -Raw | ConvertFrom-Json
  "updater.json: mode " + $uo.mode + ", lists " + $uo.lists.url
  if ($uo.mode -ne "marker" -or $uo.lists.url -ne $orgDir -or @($uo.lists.public_keys)[0] -ne $orgPub) { Fail "updater.json is not the one given with -UpdateConfig" }
}
# a broken -UpdateConfig (unknown key) is refused at the start, before anything changes (docscan-updater -CheckConfig);
# the services keep running
$badCfg = "$Work\updater-bad.json"; [IO.File]::WriteAllText($badCfg, '{"mode": "marker", "lists_url": "typo"}')
$bo = & powershell -NoProfile -ExecutionPolicy Bypass -Command "& '$Work\pkg\install.ps1' -Reuse -UpdateConfig '$badCfg' -NoStart" 2>&1 | % { "$_" }
if (-not $LASTEXITCODE) { Fail "install.ps1 accepted an updater.json with an unknown key" }
elseif (-not ($bo -match 'CheckConfig.*lists_url')) { Fail "bad -UpdateConfig refused, but not by the config check: $(($bo | Select -Last 3) -join ' | ')" }
else { "bad -UpdateConfig refused: " + (@($bo -match 'CheckConfig')[0]).Trim() }
if ((Get-Service DocScanWatcher).Status -ne "Running") { Fail "a refused -UpdateConfig stopped DocScanWatcher" }
if ((Get-Content $uc -Raw | ConvertFrom-Json).mode -ne "marker") { Fail "a refused -UpdateConfig changed updater.json" }
$ij = "$env:ProgramData\DocScan\install.json"
if (-not (Test-Path $ij)) { Fail "no $ij" } else { $j = Get-Content $ij -Raw | ConvertFrom-Json; "install.json: " + $j.installed + ", DetectOnly " + $j.params.DetectOnly + ", WatchPath " + ($j.params.WatchPath -join ";") }
# audit outside the web: the installer's record (who installed, how) and the service start, in docscan-results.json
$resf = "$env:ProgramData\DocScan\results\docscan-results.json"
$aud = @(Get-Content $resf -Encoding UTF8 -EA SilentlyContinue | ? { $_ -match '"event":"Admin"' })
foreach ($a in "docscan-installed|docscan-updated", "watcher-started") {
  if (-not ($aud -match ('"action":"(' + $a + ')"'))) { Fail "no audit record $a in docscan-results.json" }
}
# the commands in the machine PATH: docscan-web / docscan-watcher / docscan-updater from a new console
$mpath = @([Environment]::GetEnvironmentVariable("Path", "Machine") -split ";")
foreach ($d in "watcher", "web", "updater") {
  if ($mpath -notcontains "$env:ProgramW6432\DocScan\$d") { Fail "PATH: no $env:ProgramW6432\DocScan\$d" }
}
$env:Path = ($mpath -join ";")
$wc = Get-Command docscan-web -EA SilentlyContinue
if (-not $wc) { Fail "docscan-web is not found through PATH" } else { "PATH: docscan-watcher, docscan-web, docscan-updater - ok" }
"audit: installer and service records - ok (" + (@($aud | % { ([regex]'"action":"([^"]+)"').Match($_).Groups[1].Value }) -join ", ") + ")"
# the web interface: service DocScanWeb, a trusted certificate for 127.0.0.1 (no -SkipCertificateCheck: Windows must
# trust it) in the computer's store with a key that cannot be exported, sign-in only as an administrator from the own
# Windows session, the Windows password again for a dangerous action, the audit records
$wsv = Get-CimInstance Win32_Service -Filter "Name='DocScanWeb'"
$webDir = "$env:ProgramData\DocScan\web"
if (-not $wsv) { Fail "no service DocScanWeb" }
else {
  "web: " + $wsv.State + ", start " + $wsv.StartMode + ", account " + $wsv.StartName
  if ($wsv.State -ne "Running" -or $wsv.StartMode -ne "Auto" -or $wsv.StartName -ne "LocalSystem") { Fail "DocScanWeb must run automatically as LocalSystem" }
  $wc = @(Get-ChildItem Cert:\LocalMachine\Root | ? { $_.Subject -like "CN=DocScan Web 127.0.0.1*" })
  if ($wc.Count -ne 1) { Fail "web: $($wc.Count) DocScan certificates in the trusted root store (expected 1)" }
  # by SID (group names depend on the Windows language): only SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544)
  $sids = @((Get-Acl $webDir).Access | % { try { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { "$($_.IdentityReference)" } } | Sort-Object -Unique)
  $other = @($sids | ? { $_ -ne "S-1-5-18" -and $_ -ne "S-1-5-32-544" })
  if ($other.Count) { Fail "web: $webDir is open to $($other -join ', ') (only SYSTEM and Administrators)" }
  # the certificate lives in the computer's store (My) with a CNG key that cannot be exported; no keys / passwords on disk
  $mc = @(Get-ChildItem Cert:\LocalMachine\My | ? { $_.Subject -like "CN=DocScan Web 127.0.0.1*" })
  if ($mc.Count -ne 1 -or -not $mc[0].HasPrivateKey) { Fail "web: $($mc.Count) DocScan certificates in LocalMachine\My, key: $(if ($mc) { $mc[0].HasPrivateKey }) (expected 1 with a key)" }
  else {
    try {
      $k = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($mc[0])
      if ($k.Key.ExportPolicy -ne [Security.Cryptography.CngExportPolicies]::None) { Fail "web: the certificate key is exportable ($($k.Key.ExportPolicy))" }
      elseif ($wc.Count -and $mc[0].Thumbprint -ne $wc[0].Thumbprint) { Fail "web: the trusted certificate (Root) is not the one in My" }
      else { "web: certificate in LocalMachine\My, CNG key $($k.Key.KeyName), not exportable - ok" }
    } catch { Fail "web: the certificate key: $($_.Exception.Message)" }
  }
  foreach ($f in "key.pem", "cert.pem", "auth.json", "initial-password.txt") { if (Test-Path "$webDir\$f") { Fail "web: $webDir\$f exists (no keys or passwords on disk any more)" } }
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  $u = "https://127.0.0.1:8741"
  # sign-in form: the form token, then the Windows account; @{ ok; code; s (session); r (the page after the redirect) }
  function Web-Login($name, $pass) {
    $r = Invoke-WebRequest -UseBasicParsing "$u/login" -SessionVariable ws -TimeoutSec 15
    $pre = [regex]::Match($r.Content, 'name="pre" value="([^"]+)"').Groups[1].Value
    try {
      $r = Invoke-WebRequest -UseBasicParsing "$u/login" -WebSession $ws -Method Post -Body @{ pre = $pre; next = "/"; name = $name; password = $pass } -TimeoutSec 30
      return @{ ok = $true; code = [int]$r.StatusCode; s = $ws; r = $r }
    } catch { return @{ ok = $false; code = [int]$_.Exception.Response.StatusCode } }
  }
  if (-not $smokeUsers) { Fail "web: the temporary Windows accounts were not created" }
  else {
    try {
      # from THIS session (the CI administrator): the password of another administrator / of a non-administrator - refused
      $x = Web-Login "docscan-sm-adm" $smokePw
      if ($x.ok -or $x.code -ne 401) { Fail "web: signed in with the password of ANOTHER account than the Windows session: $($x.code) (expected 401)" }
      $x = Web-Login "docscan-sm-none" $smokePw
      if ($x.ok -or $x.code -ne 401) { Fail "web: a non-administrator signed in: $($x.code) (expected 401)" }
      # the browser of docscan-sm-adm in its own Windows session: a scheduled task as that account (RunLevel Limited =
      # the UAC filtered token, like a browser started normally)
      $cw = "$Work\webclient"
      New-Item -ItemType Directory -Force $cw | Out-Null
      icacls $cw /grant "docscan-sm-adm:(OI)(CI)M" | Out-Null
      [IO.File]::WriteAllText("$cw\pw.txt", $smokePw)
      [IO.File]::WriteAllText("$cw\client.ps1", @'
param([string]$Dir)
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$u = "https://127.0.0.1:8741"
$pw = (Get-Content "$Dir\pw.txt" -Raw).Trim()
$res = [ordered]@{ user = "$env:COMPUTERNAME\$env:USERNAME" }
function Login($name, $pass) {
  $r = Invoke-WebRequest -UseBasicParsing "$u/login" -SessionVariable ws -TimeoutSec 15
  $pre = [regex]::Match($r.Content, 'name="pre" value="([^"]+)"').Groups[1].Value
  try {
    $r = Invoke-WebRequest -UseBasicParsing "$u/login" -WebSession $ws -Method Post -Body @{ pre = $pre; next = "/"; name = $name; password = $pass } -TimeoutSec 30
    return @{ code = [int]$r.StatusCode; s = $ws; r = $r }
  } catch { return @{ code = [int]$_.Exception.Response.StatusCode } }
}
try {
  $res.wrong = (Login $env:USERNAME "wrong-$pw").code
  Start-Sleep -Seconds 3   # the 3rd failed sign-in in a row (2 from the CI session): DocScan waits 1 s before the next
  $x = Login $env:USERNAME $pw
  $res.own = $x.code
  $res.page = [bool]($x.r -and $x.r.Content -match 'href="/detections"' -and $x.r.Content -match [regex]::Escape($env:USERNAME))
  if ($x.s) {
    $csrf = [regex]::Match($x.r.Content, 'name="csrf" value="([^"]+)"').Groups[1].Value
    $r = Invoke-WebRequest -UseBasicParsing "$u/mode" -WebSession $x.s -Method Post -Body @{ csrf = $csrf; mode = "detect" } -TimeoutSec 15
    $res.noconfirm = "$($r.BaseResponse.ResponseUri)"
    # installed with -DetectOnly: "detect" would be "not changed" (no change - no watcher-settings record); to the full
    # mode and back, both with the password
    $r = Invoke-WebRequest -UseBasicParsing "$u/mode" -WebSession $x.s -Method Post -Body @{ csrf = $csrf; mode = "full"; confirm_pw = $pw } -TimeoutSec 30
    $res.confirm = "$($r.BaseResponse.ResponseUri)"
    $r = Invoke-WebRequest -UseBasicParsing "$u/mode" -WebSession $x.s -Method Post -Body @{ csrf = $csrf; mode = "detect"; confirm_pw = $pw } -TimeoutSec 30
    $res.back = "$($r.BaseResponse.ResponseUri)"
    $res.cookie = "$(($x.s.Cookies.GetCookies([Uri]$u) | ? { $_.Name -eq 'docscan_session' }).Value)"
  }
} catch { $res.error = $_.Exception.Message }
[IO.File]::WriteAllText("$Dir\out.json", ($res | ConvertTo-Json))
'@)
      $tn = "DocScan smoke web"
      $act = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$cw\client.ps1`" -Dir `"$cw`""
      Register-ScheduledTask -TaskName $tn -Action $act -User "$env:COMPUTERNAME\docscan-sm-adm" -Password $smokePw -RunLevel Limited -Force | Out-Null
      Start-ScheduledTask -TaskName $tn
      for ($t = 0; $t -lt 180 -and -not (Test-Path "$cw\out.json"); $t += 2) { Start-Sleep 2 }
      Unregister-ScheduledTask -TaskName $tn -Confirm:$false -EA SilentlyContinue
      Remove-Item "$cw\pw.txt" -Force -EA SilentlyContinue
      if (-not (Test-Path "$cw\out.json")) { Fail "web: the browser check as docscan-sm-adm did not run (scheduled task, 180 s)" }
      else {
        $o = Get-Content "$cw\out.json" -Raw | ConvertFrom-Json
        if ($o.error) { Fail "web: browser check as $($o.user): $($o.error)" }
        if ($o.wrong -ne 401) { Fail "web: a wrong Windows password: $($o.wrong) (expected 401)" }
        if ($o.own -ne 200 -or -not $o.page) { Fail "web: an administrator cannot sign in from the own Windows session (UAC filtered token): $($o.own)" }
        if ("$($o.noconfirm)" -notmatch 'err=') { Fail "web: a dangerous action (mode) without the Windows password was done" }
        if ("$($o.confirm)" -match 'err=' -or -not $o.confirm) { Fail "web: the mode change with the right Windows password was refused" }
        if ("$($o.back)" -match 'err=' -or -not $o.back) { Fail "web: the mode change back to Detect only was refused" }
        # the same session cookie from ANOTHER Windows session (this one): refused
        if (-not $o.cookie) { Fail "web: no session cookie from the browser check" }
        else {
          $q = [Net.HttpWebRequest]::Create("$u/")
          $q.CookieContainer = New-Object Net.CookieContainer
          $q.CookieContainer.Add((New-Object Net.Cookie("docscan_session", $o.cookie, "/", "127.0.0.1")))
          $q.AllowAutoRedirect = $false
          # a .NET method call: PowerShell wraps the WebException (MethodInvocationException) - the response is inside
          try { $qr = $q.GetResponse(); $qc = [int]$qr.StatusCode; $qr.Close() }
          catch { $we = $_.Exception; while ($we -and -not ($we -is [Net.WebException])) { $we = $we.InnerException }; $qc = if ($we -and $we.Response) { [int]$we.Response.StatusCode } else { 0 } }
          if ($qc -ne 403) { Fail "web: the session of docscan-sm-adm was accepted from another Windows session: $qc (expected 403)" }
        }
      }
      foreach ($a in "login-failed", "confirm-failed", "watcher-settings", "session-refused") {
        if (-not (Select-String -Path $results -Pattern ('"action":"' + $a + '"') -Quiet)) { Fail "web: no audit record $a for Wazuh" }
      }
      if (-not (Select-String -Path $results -Pattern '"action":"login","detail":"[^"]*","user":"[^"]*docscan-sm-adm"' -Quiet)) { Fail "web: the login record has no Windows account" }
      "web: only an administrator from the own Windows session, refusals (another account, non-administrator, foreign session), Windows password again for a dangerous action, audit - ok"
      # https://docscan.localhost: the certificate has the name; url.txt = the real address; on 443 (when the service
      # got it) the name answers. HttpWebRequest: Host = docscan.localhost over 127.0.0.1 (Windows itself does not
      # resolve *.localhost, browsers do)
      if (-not (@($wc[0].DnsNameList | % { "$_" }) -contains "docscan.localhost")) { Fail "web: the certificate has no name docscan.localhost" }
      $wu = (Get-Content "$webDir\url.txt" -EA SilentlyContinue | Select-Object -First 1)
      if ("$wu".Trim() -notmatch '^https://docscan\.localhost(:8741)?/$') { Fail "web: url.txt '$wu' (expected https://docscan.localhost[:8741]/)" }
      foreach ($port in @(8741) + $(if ("$wu".Trim() -eq "https://docscan.localhost/") { 443 } else { @() })) {
        $q = [Net.HttpWebRequest]::Create("https://127.0.0.1:$port/login")
        $q.Host = $(if ($port -eq 443) { "docscan.localhost" } else { "docscan.localhost:$port" })
        $q.Timeout = 15000
        $qr = $q.GetResponse(); $qc = [int]$qr.StatusCode; $qr.Close()
        if ($qc -ne 200) { Fail "web: Host docscan.localhost on port ${port}: $qc" }
      }
      "web: $("$wu".Trim()) - certificate name, Host docscan.localhost - ok"
    } catch { Fail "web: $($_.Exception.Message)" }
  }
}

Start-Sleep 3
# critical rules come with the rules package (rules\critical\*.yar): when the package has them, the watcher runs the check
$critN = @(Get-ChildItem "$env:ProgramW6432\DocScan\rules\critical\*.yar" -EA SilentlyContinue).Count
$wl0 = "$env:ProgramData\DocScan\results\watcher.log"
$critLine = ""
for ($t = 0; $t -lt 90 -and -not $critLine; $t += 3) {   # the line comes after the rules are compiled at start
  if (Test-Path $wl0) { $critLine = [string](Get-Content $wl0 -Encoding UTF8 | Select-String "critical: (rules|off)" | Select -Last 1) }
  if (-not $critLine) { Start-Sleep 3 }
}
if ($critN -and $critLine -notmatch 'critical: rules') { Fail "the rules package has $critN critical .yar, but the watcher says: $critLine" }
else { "critical: $critN file(s) in the rules package - $($critLine -replace '^.*?(critical: )', '$1')" }
# encrypted store (services/pkg/dsenc): no rule file and no compiled rules in clear - an antivirus must find nothing in
# DocScan's folders; and DocScan adds no Defender exclusions for them any more.
$magic = "68,83,69,78,67,1,13,10"   # "DSENC\x01\r\n"
function Test-Sealed($f) { $fs = [IO.File]::OpenRead($f); try { $b = New-Object byte[] 8; $n = $fs.Read($b, 0, 8) } finally { $fs.Close() }; ($n -eq 8) -and (($b -join ",") -eq $magic) }
$ruleFiles = @(Get-ChildItem "$env:ProgramW6432\DocScan\rules" -Recurse -File -EA SilentlyContinue | ? { $_.Extension -in ".yar", ".yara", ".rule" })
$clear = @($ruleFiles | ? { -not (Test-Sealed $_.FullName) })
if (-not $ruleFiles.Count) { Fail "no rule files under rules\" }
elseif ($clear.Count) { Fail "$($clear.Count) of $($ruleFiles.Count) rule file(s) in clear, e.g. $($clear[0].FullName)" }
else { "encrypted: $($ruleFiles.Count) rule file(s)" }
$yarc = "$env:ProgramData\DocScan\results\rules.yarc"
for ($t = 0; $t -lt 60 -and -not (Test-Path $yarc); $t += 3) { Start-Sleep 3 }
if (-not (Test-Path $yarc)) { Fail "no $yarc" } elseif (-not (Test-Sealed $yarc)) { Fail "$yarc is in clear" } else { "encrypted: rules.yarc" }
try { $ex = @((Get-MpPreference -EA Stop).ExclusionPath) } catch { $ex = @() }
$dsEx = @($ex | ? { $_ -like "$env:ProgramW6432\DocScan*" -or $_ -like "$env:ProgramData\DocScan*" })
if ($dsEx.Count) { Fail "Defender exclusions for DocScan are still set: $($dsEx -join ', ')" } else { "antivirus: no exclusions for DocScan" }
$ul = "$env:ProgramData\DocScan\results\updater.log"
if (Test-Path $ul) { "updater.log: " + (Get-Content $ul -Tail 1) } else { Fail "no $ul - the updater did not start" }

# exceptions installed, the old black list gone; a broken list is refused by the same check the watcher uses
if (-not (Test-Path "$env:ProgramData\DocScan\lists\whitelist.json")) { Fail "no lists\whitelist.json" }
if (Test-Path "$env:ProgramData\DocScan\lists\blacklist.json") { Fail "the old lists\blacklist.json was not removed" }
$chk = & "$env:ProgramW6432\DocScan\updater\docscan-updater.exe" -CheckList $badList 2>&1 | % { "$_" }
if ($LASTEXITCODE -ne 1) { Fail "-CheckList accepted a broken list: $chk" } else { "exceptions: installed, old blacklist.json removed; broken list refused - $chk" }
# signed list from the organisation's mirror: DocScanUpdater -Once installs it, refuses a forged one
$upd = "$env:ProgramW6432\DocScan\updater\docscan-updater.exe"
& $upd -Once 2>&1 | Out-Null
$inst = Get-Content "$env:ProgramData\DocScan\lists\whitelist.json" -Raw | ConvertFrom-Json
$served = Get-Content "$orgDir\whitelist.json" -Raw | ConvertFrom-Json
if ($inst.serial -ne $served.serial) { Fail "signed org list not installed by DocScanUpdater (installed serial $($inst.serial), served $($served.serial))" }
elseif (-not (Test-Path "$env:ProgramData\DocScan\lists\whitelist.json.prev")) { Fail "no backup whitelist.json.prev" }
else { "org lists: whitelist.json serial $($inst.serial) installed by DocScanUpdater, previous kept as .prev" }
$forged = (Get-Content "$orgDir\whitelist.json" -Raw) -replace '"serial":\s*\d+', ('"serial": ' + ([int64]$served.serial + 1)) -replace 'own app', 'evil app'
[IO.File]::WriteAllText("$orgDir\whitelist.json", $forged)
& $upd -Once 2>&1 | Out-Null
$inst2 = Get-Content "$env:ProgramData\DocScan\lists\whitelist.json" -Raw | ConvertFrom-Json
$ur = Get-Content "$env:ProgramData\DocScan\results\docscan-updates.json" -Tail 1 | ConvertFrom-Json
if ($inst2.serial -ne $served.serial -or $ur.update.component -ne "lists" -or $ur.update.status -ne "error") { Fail "a forged org list was not refused (installed serial $($inst2.serial), last record $($ur.update.component) $($ur.update.status))" }
else { "org lists: forged list refused - $($ur.update.message)" }

$mark = if (Test-Path $results) { (Get-Item $results).Length } else { 0 }
foreach ($s in $samples) { Copy-Item "$Repo\docscan-project\test-samples\generated\$s" $inbox }
"dropped: " + ($samples -join ", ")

# wait for one record per sample (records written after $mark)
$got = @{}
$deadline = (Get-Date).AddSeconds($TimeoutSec)
while ((Get-Date) -lt $deadline -and $got.Count -lt $samples.Count) {
  Start-Sleep 3
  if (-not (Test-Path $results)) { continue }
  $fs = [IO.File]::Open($results, 'Open', 'Read', 'ReadWrite'); [void]$fs.Seek([Math]::Min($mark, $fs.Length), 'Begin')
  $tail = (New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)).ReadToEnd(); $fs.Close()
  foreach ($l in ($tail -split "`n")) {
    if ($l -notlike '{*') { continue }
    try { $r = $l | ConvertFrom-Json } catch { continue }
    if ($r.docfile.path -like "$inbox\*") { $got[$r.docfile.name] = $r }
  }
}
foreach ($s in $samples) {
  $r = $got[$s]
  if (-not $r) { Fail "$s - no record within $TimeoutSec s"; continue }
  $ok = $r.verdict -eq $expected[$s] -and -not $r.errors
  "{0,-6} {1,-24} verdict {2,-6} expected {3,-6} {4}" -f $(if ($ok) { "ok" } else { "FAIL" }), $s, $r.verdict, $expected[$s], ($r.errors -join "; ")
  if (-not $ok) { $failed = $true }
}
# exceptions decide before the scan: our own app -> INFO by the exception (not scanned); any other exe -> scanned
$mark2 = (Get-Item $results).Length
[IO.File]::WriteAllText("$lst\setup.exe", "unknown installer " + [guid]::NewGuid())
Copy-Item $ownApp "$lst\own-app.exe"
$hits = @{}
$deadline = (Get-Date).AddSeconds($TimeoutSec)
while ((Get-Date) -lt $deadline -and $hits.Count -lt 2) {
  Start-Sleep 3
  $fs = [IO.File]::Open($results, 'Open', 'Read', 'ReadWrite'); [void]$fs.Seek([Math]::Min($mark2, $fs.Length), 'Begin')
  $tail = (New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)).ReadToEnd(); $fs.Close()
  foreach ($l in ($tail -split "`n")) {
    if ($l -notlike '{*') { continue }
    try { $r = $l | ConvertFrom-Json } catch { continue }
    if ($r.docfile.path -like "$lst\*") { $hits[$r.docfile.name] = $r }
  }
}
$r = $hits["own-app.exe"]
if (-not $r -or $r.list.list -ne "white" -or $r.verdict -ne "INFO" -or $r.list.by -ne "sha256") { Fail "exceptions: own-app.exe must be white / INFO by sha256, got $($r.list.list) / $($r.verdict) by $($r.list.by)" }
else { "exceptions: own-app.exe -> $($r.verdict) | $($r.summary)" }
$r = $hits["setup.exe"]
if (-not $r -or $r.list -or -not $r.verdict) { Fail "exceptions: setup.exe (no exception) must be scanned without a list, got $($r.list.list) / $($r.verdict)" }
else { "exceptions: setup.exe (no exception) -> scanned, $($r.verdict)" }

# recovery: the watcher process is killed (a crash) -> Windows starts the service again (sc failure: after 10 s)
$p0 = (Get-CimInstance Win32_Service -Filter "Name='DocScanWatcher'").ProcessId
if ($p0) {
  Stop-Process -Id $p0 -Force
  $p1 = 0
  for ($t = 0; $t -lt 60 -and -not $p1; $t += 3) {
    Start-Sleep 3
    $sv = Get-CimInstance Win32_Service -Filter "Name='DocScanWatcher'"
    if ($sv.State -eq "Running" -and $sv.ProcessId -and $sv.ProcessId -ne $p0) { $p1 = $sv.ProcessId }
  }
  if ($p1) { "recovery: watcher killed (pid $p0) -> service running again (pid $p1) after ~$t s" }
  else { Fail "recovery: the service did not come back within 60 s after the watcher was killed" }
} else { Fail "the service has no process" }
$log = "$env:ProgramData\DocScan\results\watcher.log"
if (Test-Path $log) { "--- watcher.log (tail)"; Get-Content $log -Tail 6 | % { "  $_" } }

# portable DocScan (DOCSCAN.md#portable): make-portable.ps1 from the package -> a "stick" folder; docscan.exe -Detect
# leaves the document as it is, -Disarm cures it and keeps the original encrypted in quarantine\ on the "stick"
if ($Rules) {
  $usb = "$Work\usb\DocScan"; $pd = "$Work\pdocs"; $doc = "macro_deep_shell.docm"
  New-Item -ItemType Directory -Force $pd | Out-Null
  Copy-Item "$Repo\docscan-project\test-samples\generated\$doc" $pd
  $sha0 = (Get-FileHash "$pd\$doc").Hash
  Test-PkgSums "before make-portable"
  $mo = & powershell -NoProfile -ExecutionPolicy Bypass -File "$Work\pkg\make-portable.ps1" -Target $usb -Rules $Rules 2>&1 | % { "$_" }
  if ($LASTEXITCODE -or -not (Test-Path "$usb\docscan.exe")) { Fail "make-portable.ps1: $(($mo | Select -Last 3) -join ' | ')" }
  else {
    $eap = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    $po = & "$usb\docscan.exe" -ScanPath $pd -Detect 2>&1 | % { "$_" }; $prc = $LASTEXITCODE
    $ErrorActionPreference = $eap
    $run = Get-ChildItem "$usb\results" -Directory | ? { $_.Name -ne "scan" } | Sort Name | Select -Last 1
    if ($prc -ne 3) { Fail "portable -Detect: exit $prc, want 3 (threat): $(($po | Select -Last 4) -join ' | ')" }
    elseif (-not $run -or -not (Select-String -LiteralPath "$($run.FullName)\report.txt" -Pattern $doc -SimpleMatch -Quiet)) { Fail "portable -Detect: no $doc in report.txt" }
    elseif ((Get-FileHash "$pd\$doc").Hash -ne $sha0) { Fail "portable -Detect changed the document" }
    else {
      $ErrorActionPreference = "Continue"
      $po = & "$usb\docscan.exe" -ScanPath $pd -Disarm 2>&1 | % { "$_" }; $prc = $LASTEXITCODE
      $ErrorActionPreference = $eap
      $run = Get-ChildItem "$usb\results" -Directory | ? { $_.Name -ne "scan" } | Sort Name | Select -Last 1
      $q = @(Get-ChildItem "$($run.FullName)\quarantine" -File -EA SilentlyContinue)
      if ($prc -ne 3 -or (Get-FileHash "$pd\$doc").Hash -eq $sha0) { Fail "portable -Disarm: exit $prc, document changed: $((Get-FileHash "$pd\$doc").Hash -ne $sha0)" }
      elseif ($q.Count -ne 1 -or -not (Test-Sealed $q[0].FullName)) { Fail "portable -Disarm: quarantine $($q.Count) file(s), want 1 encrypted" }
      else { "portable: make-portable ok; -Detect found $doc (unchanged); -Disarm cured it, original encrypted in quarantine on the stick" }
    }
  }
}

# remove DocScan again: the stand stays clean for the next run (the temporary Windows accounts too)
& powershell -NoProfile -ExecutionPolicy Bypass -File "$env:ProgramW6432\DocScan\uninstall.ps1" -Purge 2>&1 | % { "  $_" }
Remove-SmokeUsers
if (@(Get-ChildItem Cert:\LocalMachine\My | ? { $_.Subject -like "CN=DocScan Web 127.0.0.1*" }).Count) { Fail "uninstall left the web certificate in LocalMachine\My" }

if (@([Environment]::GetEnvironmentVariable("Path", "Machine") -split ";") -match [regex]::Escape("$env:ProgramW6432\DocScan\")) { Fail "uninstall left DocScan folders in the machine PATH" }
if (@(Get-ChildItem Cert:\LocalMachine\Root | ? { $_.Subject -like "CN=DocScan Web 127.0.0.1*" }).Count) { Fail "uninstall left the web certificate in the trusted root store" }
Remove-Item $Work -Recurse -Force -EA SilentlyContinue
if ($failed) { "RESULT: FAIL"; exit 1 }
"RESULT: OK ($($samples.Count) samples, Go watcher as a service, restart after a crash, web interface)"
exit 0
