param([string]$PomPath = '.\pom.xml')   # ファイル、またはフォルダ(再帰的に pom.xml を探す)
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
# プロキシ認証が必要な環境では次の行を有効化
# [System.Net.WebRequest]::DefaultWebProxy.Credentials = [System.Net.CredentialCache]::DefaultCredentials

$osv     = 'https://api.osv.dev/v1'
$central = 'https://repo1.maven.org/maven2'
$pomCache = @{}

function ConvertTo-PomXml([string]$text) {
    $text = $text.TrimStart([char]0xFEFF)
    $text = [regex]::Replace($text, '\sxmlns="[^"]*"', '')   # 既定の名前空間を除去
    return [xml]$text
}

function Get-RemotePom($g, $a, $v) {
    $key = "${g}:${a}:${v}"
    if ($pomCache.ContainsKey($key)) { return $pomCache[$key] }
    $url = "$central/$($g.Replace('.','/'))/$a/$v/$a-$v.pom"
    try {
        $r = Invoke-WebRequest -Uri $url -UseBasicParsing
        $txt = [Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray())
        $x = ConvertTo-PomXml $txt
    } catch {
        Write-Warning "POM fetch failed: $key"
        $x = $null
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

# pom を解析して、プロパティとバージョン管理表(親・BOM込み)を返す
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

    # 親pom(ローカルの ../pom.xml を優先、なければ Maven Central)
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

    # 自pomの dependencyManagement(import の BOM も展開)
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

# ---------- 1) pom.xml から直接依存を列挙 ----------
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
$deps = $deps | Sort-Object G, A, V -Unique
Write-Host "Resolved: $($deps.Count)  Unresolved: $($unresolved.Count)"
if ($unresolved) { $unresolved | Export-Csv .\unresolved.csv -NoTypeInformation -Encoding UTF8 }

# ---------- 2) CVSS v3 計算 ----------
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

# ---------- 3) OSV に一括照会 ----------
$hits = @()
for ($i = 0; $i -lt $deps.Count; $i += 500) {
    $chunk = @($deps[$i..([Math]::Min($i + 499, $deps.Count - 1))])
    $queries = @($chunk | ForEach-Object {
        @{ package = @{ purl = "pkg:maven/$($_.G)/$($_.A)@$($_.V)" } }
    })
    $body = @{ queries = $queries } | ConvertTo-Json -Depth 6
    $r = Invoke-RestMethod -Method Post -Uri "$osv/querybatch" -ContentType 'application/json' -Body $body
    for ($j = 0; $j -lt $chunk.Count; $j++) {
        foreach ($v in @($r.results[$j].vulns)) {
            if ($v) { $hits += [pscustomobject]@{ Dep = $chunk[$j]; Id = $v.id } }
        }
    }
}
Write-Host "Vulnerability hits: $($hits.Count)"

# ---------- 4) 詳細取得 -> CSV ----------
$cache = @{}
$rows = foreach ($h in $hits) {
    if (-not $cache.ContainsKey($h.Id)) {
        $cache[$h.Id] = Invoke-RestMethod -Uri "$osv/vulns/$($h.Id)"
        Start-Sleep -Milliseconds 100
    }
    $v = $cache[$h.Id]
    $name = "$($h.Dep.G):$($h.Dep.A)"
    $cve = ((@($v.id) + @($v.aliases)) | Where-Object { $_ -like 'CVE-*' }) -join ','

    $ver = ''; $score = ''; $vector = ''
    $s3 = @($v.severity) | Where-Object { $_.type -eq 'CVSS_V3' } | Select-Object -First 1
    $s4 = @($v.severity) | Where-Object { $_.type -eq 'CVSS_V4' } | Select-Object -First 1
    if ($s3)     { $ver = '3.x'; $vector = $s3.score; $score = Get-Cvss3 $s3.score }
    elseif ($s4) { $ver = '4.0'; $vector = $s4.score }

    $fixed = @($v.affected | Where-Object { $_.package.name -eq $name } |
        ForEach-Object { $_.ranges } | ForEach-Object { $_.events } |
        Where-Object { $_.fixed } | ForEach-Object { $_.fixed }) | Sort-Object -Unique

    [pscustomobject]@{
        groupId = $h.Dep.G; artifactId = $h.Dep.A; version = $h.Dep.V; scope = $h.Dep.Scope
        ID = $h.Id; CVE = $cve; CVSS_ver = $ver; CVSS_score = $score; CVSS_vector = $vector
        GHSA_severity = $v.database_specific.severity
        fixed_in = $fixed -join ','; summary = $v.summary
    }
}

$rows | Sort-Object @{ Expression = { if ("$($_.CVSS_score)" -ne '') { [double]$_.CVSS_score } else { -1 } } } -Descending |
    Export-Csv .\vulns.csv -NoTypeInformation -Encoding UTF8
Write-Host "Wrote vulns.csv"
