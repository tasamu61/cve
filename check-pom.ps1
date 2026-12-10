# check-pom.ps1
# Lists the direct dependencies of pom.xml and looks up known vulnerabilities (OSV).
# Outputs: vulns.csv (findings), checked.csv (coverage of every dependency), unresolved.csv.
# All network access uses curl.exe (no Invoke-WebRequest / Invoke-RestMethod).
# This file is ASCII only, so the file encoding does not matter.
param(
    [string]$PomPath = '.\pom.xml',   # a pom.xml file, or a folder (searched recursively)
    [string]$Proxy = '',              # e.g. http://proxy.example.local:8080
    [switch]$ProxyAuth,               # authenticate to the proxy with the current Windows account
    [switch]$SslNoRevoke              # skip the certificate revocation check (restricted networks)
)
$ErrorActionPreference = 'Stop'

if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) {
    throw 'curl.exe was not found. It is bundled with Windows 10 (1803 or later) and Windows 11.'
}

$osv      = 'https://api.osv.dev/v1'
$central  = 'https://repo1.maven.org/maven2'
$pomCache = @{}

# ---------- curl.exe wrapper ----------
# Returns @{ Code = HTTP status; Text = response body (UTF-8) }.
# The body is written to a temp file and read back as UTF-8, so non-ASCII text is not garbled.
function Get-CurlResponse([string]$Url, [string]$JsonBody = '') {
    $out = [IO.Path]::GetTempFileName()
    $in  = $null
    try {
        $a = @('--silent', '--show-error', '--location',
               '--retry', '3', '--retry-delay', '2',
               '--connect-timeout', '20', '--max-time', '120',
               '--output', $out, '--write-out', '%{http_code}')
        if ($Proxy)       { $a += @('--proxy', $Proxy) }
        if ($ProxyAuth)   { $a += @('--proxy-negotiate', '--proxy-user', ':') }
        if ($SslNoRevoke) { $a += '--ssl-no-revoke' }
        if ($JsonBody) {
            $in = [IO.Path]::GetTempFileName()
            [IO.File]::WriteAllText($in, $JsonBody, (New-Object Text.UTF8Encoding($false)))
            $a += @('--header', 'Content-Type: application/json', '--data-binary', "@$in")
        }
        $a += $Url
        $code = & curl.exe @a
        if ($LASTEXITCODE -ne 0) { throw "curl.exe failed (exit code $LASTEXITCODE): $Url" }
        $text = [IO.File]::ReadAllText($out, [Text.Encoding]::UTF8)
        return [pscustomobject]@{ Code = [int]("$code".Trim()); Text = $text }
    } finally {
        Remove-Item $out -ErrorAction SilentlyContinue
        if ($in) { Remove-Item $in -ErrorAction SilentlyContinue }
    }
}

# GET (no body) or POST (with body) to the OSV API; returns the parsed JSON.
function Get-OsvJson([string]$Path, $Body = $null) {
    $json = ''
    if ($Body) { $json = $Body | ConvertTo-Json -Depth 6 -Compress }
    $r = Get-CurlResponse "$osv/$Path" $json
    if ($r.Code -ne 200) { throw "OSV API error (HTTP $($r.Code)): $Path" }
    return ($r.Text | ConvertFrom-Json)
}

# ---------- POM helpers ----------
function ConvertTo-PomXml([string]$text) {
    $text = $text.TrimStart([char]0xFEFF)
    $text = [regex]::Replace($text, '\sxmlns="[^"]*"', '')   # drop the default namespace
    return [xml]$text
}

function Get-RemotePom($g, $a, $v) {
    $key = "${g}:${a}:${v}"
    if ($pomCache.ContainsKey($key)) { return $pomCache[$key] }
    $url = "$central/$($g.Replace('.','/'))/$a/$v/$a-$v.pom"
    $x = $null
    try {
        $r = Get-CurlResponse $url
        if ($r.Code -eq 200) { $x = ConvertTo-PomXml $r.Text }
        else { Write-Warning "POM fetch failed (HTTP $($r.Code)): $key" }
    } catch {
        Write-Warning "POM fetch failed: $key ($($_.Exception.Message))"
    }
    $pomCache[$key] = $x
    return $x
}

function Expand-Props([string]$s, $props) {
    if (-not $s) { return $s }
    for ($i = 0; $i -lt 10 -and $s -match '\$\{([^}]+)\}'; $i++) {
        $s = [regex]::Replace($s, '\$\{([^}]+)\}', {
            param($m)
            $k = $m.Groups[1].Value
            if ($props.ContainsKey($k)) { $props[$k] } else { $m.Value }
        })
    }
    return $s
}

# Parses a pom and returns its properties and managed versions (parent and imported BOMs included).
function Resolve-Pom($xml, [string]$dir, [int]$depth = 0) {
    $props = @{}; $managed = @{}
    $p = $xml.project
    if ($depth -gt 8) { return @{ Props = $props; Managed = $managed } }

    $g = $p.groupId;  if (-not $g) { $g = $p.parent.groupId }
    $v = $p.version;  if (-not $v) { $v = $p.parent.version }
    foreach ($k in 'project.version','pom.version','version') { $props[$k] = $v }
    foreach ($k in 'project.groupId','pom.groupId','groupId')  { $props[$k] = $g }
    if ($p.parent) { $props['project.parent.version'] = $p.parent.version }

    if ($p.properties) {
        foreach ($n in $p.properties.ChildNodes) {
            if ($n.NodeType -eq 'Element') { $props[$n.LocalName] = $n.InnerText.Trim() }
        }
    }

    # Parent pom: prefer the local ..\pom.xml, otherwise fetch from Maven Central
    $parentRes = $null
    if ($p.parent) {
        $px = $null; $pdir = $dir
        $local = if ($dir) { Join-Path $dir '..\pom.xml' } else { $null }
        if ($local -and (Test-Path $local)) {
            $cand = ConvertTo-PomXml (Get-Content $local -Raw -Encoding UTF8)
            if ($cand.project.artifactId -eq $p.parent.artifactId) {
                $px = $cand; $pdir = Split-Path (Resolve-Path $local) -Parent
            }
        }
        if (-not $px) { $px = Get-RemotePom $p.parent.groupId $p.parent.artifactId $p.parent.version; $pdir = $null }
        if ($px) {
            $parentRes = Resolve-Pom $px $pdir ($depth + 1)
            foreach ($k in $parentRes.Props.Keys) {
                if (-not $props.ContainsKey($k)) { $props[$k] = $parentRes.Props[$k] }
            }
        }
    }

    # dependencyManagement of this pom (BOMs with scope=import are expanded)
    $dm = $p.dependencyManagement.dependencies.dependency
    foreach ($d in @($dm)) {
        if (-not $d) { continue }
        $dg = Expand-Props $d.groupId $props
        $da = Expand-Props $d.artifactId $props
        $dv = Expand-Props $d.version $props
        if ($d.scope -eq 'import' -and $d.type -eq 'pom') {
            $bx = Get-RemotePom $dg $da $dv
            if ($bx) {
                $bom = Resolve-Pom $bx $null ($depth + 1)
                foreach ($k in $bom.Managed.Keys) {
                    if (-not $managed.ContainsKey($k)) { $managed[$k] = $bom.Managed[$k] }
                }
            }
        } else {
            $k = "${dg}:${da}"
            if (-not $managed.ContainsKey($k)) { $managed[$k] = $dv }
        }
    }
    if ($parentRes) {
        foreach ($k in $parentRes.Managed.Keys) {
            if (-not $managed.ContainsKey($k)) { $managed[$k] = $parentRes.Managed[$k] }
        }
    }
    return @{ Props = $props; Managed = $managed }
}

# Returns "group:artifact:version" if the dependency's own pom declares a relocation, else ''.
function Get-Relocation($g, $a, $v) {
    $px = Get-RemotePom $g $a $v
    if (-not $px) { return '' }
    $rel = $px.SelectSingleNode('//distributionManagement/relocation')
    if (-not $rel) { return '' }
    $rg = $g; $ra = $a; $rv = $v
    $n = $rel.SelectSingleNode('groupId');    if ($n) { $rg = $n.InnerText.Trim() }
    $n = $rel.SelectSingleNode('artifactId'); if ($n) { $ra = $n.InnerText.Trim() }
    $n = $rel.SelectSingleNode('version');    if ($n) { $rv = $n.InnerText.Trim() }
    return "${rg}:${ra}:${rv}"
}

# ---------- CVSS v3.x base score ----------
function Get-Cvss3([string]$vec) {
    $m = @{}
    $vec.Split('/') | Select-Object -Skip 1 | ForEach-Object { $k, $x = $_.Split(':'); $m[$k] = $x }
    $AV = @{N=0.85;A=0.62;L=0.55;P=0.2}[$m['AV']]
    $AC = @{L=0.77;H=0.44}[$m['AC']]
    $UI = @{N=0.85;R=0.62}[$m['UI']]
    if ($m['S'] -eq 'U') { $PR = @{N=0.85;L=0.62;H=0.27}[$m['PR']] }
    else                 { $PR = @{N=0.85;L=0.68;H=0.5}[$m['PR']] }
    $cia = @{H=0.56;L=0.22;N=0}
    $iss = 1 - (1-$cia[$m['C']]) * (1-$cia[$m['I']]) * (1-$cia[$m['A']])
    if ($m['S'] -eq 'U') { $imp = 6.42 * $iss }
    else { $imp = 7.52 * ($iss - 0.029) - 3.25 * [Math]::Pow($iss - 0.02, 15) }
    if ($imp -le 0) { return 0 }
    $expl = 8.22 * $AV * $AC * $PR * $UI
    if ($m['S'] -eq 'U') { $raw = [Math]::Min($imp + $expl, 10) }
    else                 { $raw = [Math]::Min(1.08 * ($imp + $expl), 10) }
    return [Math]::Ceiling([Math]::Round($raw * 10, 5)) / 10
}

# ---------- 1) Collect direct dependencies from pom.xml ----------
$files = if (Test-Path $PomPath -PathType Container) {
    Get-ChildItem $PomPath -Recurse -Filter pom.xml
} else { Get-Item $PomPath }

$deps = @(); $unresolved = @()
foreach ($f in $files) {
    $xml = ConvertTo-PomXml (Get-Content $f.FullName -Raw -Encoding UTF8)
    $res = Resolve-Pom $xml $f.DirectoryName
    $all = @($xml.project.dependencies.dependency) +
           @($xml.project.profiles.profile.dependencies.dependency)
    foreach ($d in $all) {
        if (-not $d) { continue }
        $g = Expand-Props $d.groupId $res.Props
        $a = Expand-Props $d.artifactId $res.Props
        $v = Expand-Props $d.version $res.Props
        if (-not $v) { $v = $res.Managed["${g}:${a}"] }
        $o = [pscustomobject]@{ G=$g; A=$a; V=$v; Scope=$d.scope; Pom=$f.FullName }
        if (-not $v -or $v -match '\$\{|[\[\(,]') { $unresolved += $o } else { $deps += $o }
    }
}
$deps = @($deps | Sort-Object G, A, V -Unique)
Write-Host "Resolved: $($deps.Count)  Unresolved: $($unresolved.Count)"
if ($unresolved) { $unresolved | Export-Csv .\unresolved.csv -NoTypeInformation -Encoding UTF8 }

# ---------- 2) Batch query to OSV ----------
$hits = @()
for ($i = 0; $i -lt $deps.Count; $i += 500) {
    $chunk = @($deps[$i..([Math]::Min($i + 499, $deps.Count - 1))])
    $queries = @($chunk | ForEach-Object {
        @{ package = @{ purl = "pkg:maven/$($_.G)/$($_.A)@$($_.V)" } }
    })
    $r = Get-OsvJson 'querybatch' @{ queries = $queries }
    for ($j = 0; $j -lt $chunk.Count; $j++) {
        foreach ($v in @($r.results[$j].vulns)) {
            if ($v) { $hits += [pscustomobject]@{ Dep = $chunk[$j]; Id = $v.id } }
        }
    }
}
Write-Host "Vulnerability hits: $($hits.Count)"

# ---------- 3) Fetch details and write CSV ----------
$cache = @{}
$rows = foreach ($h in $hits) {
    if (-not $cache.ContainsKey($h.Id)) {
        $cache[$h.Id] = Get-OsvJson "vulns/$($h.Id)"
        Start-Sleep -Milliseconds 100
    }
    $v = $cache[$h.Id]
    $name = "$($h.Dep.G):$($h.Dep.A)"
    $cve = ((@($v.id) + @($v.aliases)) | Where-Object { $_ -like 'CVE-*' }) -join ','

    # An advisory can carry both CVSS v3.x and v4.0; keep both.
    $v3ver = ''; $v3score = ''; $v3vec = ''; $v4vec = ''
    $s3 = @($v.severity) | Where-Object { $_.type -eq 'CVSS_V3' } | Select-Object -First 1
    $s4 = @($v.severity) | Where-Object { $_.type -eq 'CVSS_V4' } | Select-Object -First 1
    if ($s3) {
        $v3vec = $s3.score
        if ($v3vec -match '^CVSS:(3\.[01])/') { $v3ver = $Matches[1] }
        try { $v3score = Get-Cvss3 $v3vec } catch { $v3score = '' }
    }
    if ($s4) { $v4vec = $s4.score }

    $fixed = @($v.affected | Where-Object { $_.package.name -eq $name } |
        ForEach-Object { $_.ranges } | ForEach-Object { $_.events } |
        Where-Object { $_.fixed } | ForEach-Object { $_.fixed }) | Sort-Object -Unique

    [pscustomobject]@{
        groupId = $h.Dep.G; artifactId = $h.Dep.A; version = $h.Dep.V; scope = $h.Dep.Scope
        ID = $h.Id; CVE = $cve
        CVSS3_ver = $v3ver; CVSS3_score = $v3score; CVSS3_vector = $v3vec; CVSS4_vector = $v4vec
        GHSA_severity = $v.database_specific.severity
        fixed_in = $fixed -join ','; summary = $v.summary
    }
}

if ($rows) {
    $rows | Sort-Object @{ Expression = { if ("$($_.CVSS3_score)" -ne '') { [double]$_.CVSS3_score } else { -1 } } } -Descending |
        Export-Csv .\vulns.csv -NoTypeInformation -Encoding UTF8
    Write-Host "Wrote vulns.csv"
} else {
    Write-Host "No known vulnerabilities found. vulns.csv was not written (a file from an earlier run may still exist)."
}

# ---------- 4) Coverage check -> checked.csv ----------
# For every dependency: is it in Maven Central, does OSV have ANY advisory history for the
# package (all versions), is the artifact relocated, and what is the latest release.
#   A = not in Maven Central (outside OSV's Maven coverage)
#   B = in Central and OSV has advisories for some version (package is tracked)
#   C = in Central but OSV has no advisory for any version (clean, or simply not tracked)
#   U = version could not be resolved (NOT checked)
#   ? = lookup failed
Write-Host "Checking coverage ..."

$hitCount = @{}
foreach ($h in $hits) {
    $k = "$($h.Dep.G):$($h.Dep.A):$($h.Dep.V)"
    $hitCount[$k] = 1 + [int]$hitCount[$k]
}

$gaList = @($deps | ForEach-Object { "$($_.G):$($_.A)" } | Sort-Object -Unique)

# 4-1) OSV: all-version history per package (purl without version)
$history = @{}
for ($i = 0; $i -lt $gaList.Count; $i += 500) {
    $chunk = @($gaList[$i..([Math]::Min($i + 499, $gaList.Count - 1))])
    $queries = @($chunk | ForEach-Object {
        $pg, $pa = $_.Split(':')
        @{ package = @{ purl = "pkg:maven/$pg/$pa" } }
    })
    $r = Get-OsvJson 'querybatch' @{ queries = $queries }
    for ($j = 0; $j -lt $chunk.Count; $j++) {
        $res = $r.results[$j]
        $n = @($res.vulns | Where-Object { $_ }).Count
        $history[$chunk[$j]] = [pscustomobject]@{ N = $n; More = [bool]$res.next_page_token }
    }
}

# 4-2) Maven Central: maven-metadata.xml per package
$meta = @{}
foreach ($ga in $gaList) {
    $pg, $pa = $ga.Split(':')
    $info = [pscustomobject]@{ InCentral = ''; Versions = @(); Latest = ''; Updated = '' }
    try {
        $r = Get-CurlResponse "$central/$($pg.Replace('.','/'))/$pa/maven-metadata.xml"
        if ($r.Code -eq 200) {
            $mx = [xml]($r.Text.TrimStart([char]0xFEFF))
            $info.InCentral = 'yes'
            $info.Versions = @($mx.SelectNodes('//versions/version') | ForEach-Object { $_.InnerText.Trim() })
            $ln = $mx.SelectSingleNode('//versioning/release')
            if (-not $ln) { $ln = $mx.SelectSingleNode('//versioning/latest') }
            if ($ln) { $info.Latest = $ln.InnerText.Trim() }
            $un = $mx.SelectSingleNode('//versioning/lastUpdated')
            if ($un -and $un.InnerText.Trim().Length -ge 8) {
                $t = $un.InnerText.Trim()
                $info.Updated = $t.Substring(0,4) + '-' + $t.Substring(4,2) + '-' + $t.Substring(6,2)
            }
        } elseif ($r.Code -eq 404) {
            $info.InCentral = 'no'
        } else {
            $info.InCentral = "error(HTTP $($r.Code))"
        }
    } catch {
        $info.InCentral = 'error'
    }
    $meta[$ga] = $info
}

# 4-3) Build rows
$checked = @(foreach ($d in $deps) {
    $ga = "$($d.G):$($d.A)"
    $m  = $meta[$ga]
    $hs = $history[$ga]
    $verIn = ''; $reloc = ''; $note = @()

    if ($m.InCentral -eq 'yes') {
        $verIn = if ($m.Versions -contains $d.V) { 'yes' } else { 'no' }
        if ($verIn -eq 'no') { $note += 'this version is not in Central' }
        else {
            $reloc = Get-Relocation $d.G $d.A $d.V
            if ($reloc) { $note += 'RELOCATED: also check the new coordinates' }
        }
    }

    if     ($m.InCentral -eq 'yes') { $cls = if ($hs.N -gt 0) { 'B:tracked' } else { 'C:no-advisory-history' } }
    elseif ($m.InCentral -eq 'no')  { $cls = 'A:not-in-central' }
    else                            { $cls = '?:lookup-failed'; $note += 'could not look up Maven Central' }

    $histText = "$($hs.N)"; if ($hs.More) { $histText += '+' }

    [pscustomobject]@{
        groupId = $d.G; artifactId = $d.A; version = $d.V; scope = $d.Scope
        class = $cls
        in_central = $m.InCentral
        version_in_central = $verIn
        osv_advisories_all_versions = $histText
        osv_hits_this_version = [int]$hitCount["${ga}:$($d.V)"]
        relocated_to = $reloc
        latest_release = $m.Latest
        metadata_last_updated = $m.Updated
        note = $note -join '; '
    }
})

$checked += @(foreach ($u in @($unresolved | Sort-Object G, A, V -Unique)) {
    [pscustomobject]@{
        groupId = $u.G; artifactId = $u.A; version = [string]$u.V; scope = $u.Scope
        class = 'U:version-unresolved'
        in_central = ''; version_in_central = ''
        osv_advisories_all_versions = ''; osv_hits_this_version = ''
        relocated_to = ''; latest_release = ''; metadata_last_updated = ''
        note = 'version could not be resolved; NOT checked (see unresolved.csv)'
    }
})

$checked | Sort-Object class, groupId, artifactId | Export-Csv .\checked.csv -NoTypeInformation -Encoding UTF8
$checked | Group-Object { $_.class.Substring(0,1) } | Sort-Object Name |
    ForEach-Object { Write-Host "  class $($_.Name): $($_.Count)" }
Write-Host "Wrote checked.csv"
