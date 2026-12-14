# Autopsy 플러그인(.nbm) 빌드. NetBeans · Ant 없이 JDK 와 설치된 Autopsy 의 jar 만 쓴다.
#   .\build.ps1                                  # 기본 Autopsy 위치
#   .\build.ps1 -AutopsyDir "D:\Autopsy-4.22.0"
# 결과: build\org-sllm-autopsy.nbm  → .\install.ps1 또는 Autopsy: Tools > Plugins > Downloaded > Add Plugins
param(
    [string]$AutopsyDir = $(if ($env:AUTOPSY_HOME) { $env:AUTOPSY_HOME } else { 'C:\Program Files\Autopsy-4.22.0' }),
    [string]$Version = '1.0'
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$root    = $PSScriptRoot
$src     = Join-Path $root 'src'
$build   = Join-Path $root 'build'
$classes = Join-Path $build 'classes'
$cnb     = 'org.sllm.autopsy'
$jarName = 'org-sllm-autopsy.jar'

if (-not (Test-Path "$AutopsyDir\autopsy\modules\org-sleuthkit-autopsy-core.jar")) {
    throw "Autopsy 를 찾을 수 없습니다: $AutopsyDir  (-AutopsyDir 로 지정)"
}
$javac = (Get-Command javac -ErrorAction SilentlyContinue).Source
if (-not $javac -and $env:JAVA_HOME -and (Test-Path "$env:JAVA_HOME\bin\javac.exe")) { $javac = "$env:JAVA_HOME\bin\javac.exe" }
if (-not $javac) { throw 'javac 를 찾을 수 없습니다. JDK 17 이상을 설치하세요(PATH 또는 JAVA_HOME).' }

# ---- 컴파일 클래스패스: 실제로 import 하는 모듈만
function Find-Jar([string]$name) {
    $j = Get-ChildItem -Path "$AutopsyDir\platform", "$AutopsyDir\autopsy" -Recurse -Filter "$name.jar" |
         Select-Object -First 1
    if (-not $j) { throw "$name.jar 를 찾을 수 없습니다" }
    $j.FullName
}
$cp = @(
    "$AutopsyDir\autopsy\modules\org-sleuthkit-autopsy-core.jar",
    (Get-ChildItem "$AutopsyDir\autopsy\modules\ext" -Filter 'sleuthkit-4*.jar' |
        Where-Object { $_.Name -notmatch 'caseuco' } | Select-Object -First 1).FullName,
    (Find-Jar 'org-openide-util'),
    (Find-Jar 'org-openide-util-lookup'),
    (Find-Jar 'org-openide-util-ui'),
    (Find-Jar 'org-openide-windows'),
    (Find-Jar 'org-openide-awt')
) -join ';'

# ---- 의존 모듈의 실제 버전을 manifest 에 쓴다(설치본보다 높게 쓰면 로딩이 안 된다)
function Get-ManifestValue([string]$jar, [string]$key) {
    $z = [IO.Compression.ZipFile]::OpenRead($jar)
    try {
        $r = New-Object IO.StreamReader($z.GetEntry('META-INF/MANIFEST.MF').Open())
        $text = $r.ReadToEnd() -replace "`r?`n ", ''   # 이어진 줄 합치기
        $r.Close()
    } finally { $z.Dispose() }
    foreach ($line in $text -split "`r?`n") {
        if ($line.StartsWith("${key}: ")) { return $line.Substring($key.Length + 2).Trim() }
    }
    return $null
}
function Get-Dep([string]$jar) {
    $name = Get-ManifestValue $jar 'OpenIDE-Module'
    $spec = Get-ManifestValue $jar 'OpenIDE-Module-Specification-Version'
    # 메이저.마이너까지만 요구한다
    $short = ($spec -split '\.')[0..1] -join '.'
    "$name > $short"
}
$deps = @(
    (Get-Dep "$AutopsyDir\autopsy\modules\org-sleuthkit-autopsy-core.jar"),
    (Get-Dep (Find-Jar 'org-openide-util')),
    (Get-Dep (Find-Jar 'org-openide-util-lookup')),
    (Get-Dep (Find-Jar 'org-openide-util-ui')),
    (Get-Dep (Find-Jar 'org-openide-windows')),
    (Get-Dep (Find-Jar 'org-openide-awt'))
) -join ', '

# ---- 컴파일
if (Test-Path $build) { Remove-Item -Recurse -Force $build }
New-Item -ItemType Directory -Force $classes | Out-Null
$sources = Get-ChildItem $src -Recurse -Filter *.java | ForEach-Object { $_.FullName }
& $javac -encoding UTF-8 --release 17 -proc:none -Xlint:-options -nowarn -d $classes -cp $cp @sources
if ($LASTEXITCODE -ne 0) { throw 'javac 실패' }
Get-ChildItem $src -Recurse -File | Where-Object { $_.Extension -ne '.java' } | ForEach-Object {
    $rel = $_.FullName.Substring($src.Length + 1)
    $dst = Join-Path $classes $rel
    New-Item -ItemType Directory -Force (Split-Path $dst) | Out-Null
    Copy-Item $_.FullName $dst
}

# ---- manifest (UTF-8, 72바이트 줄 제한은 지키지 않아도 NetBeans 가 읽는다 → 그래도 지킨다)
function Format-ManifestLine([string]$line) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($line)
    if ($bytes.Length -le 72) { return $line + "`r`n" }
    $out = New-Object Text.StringBuilder
    $sb = New-Object Text.StringBuilder; $len = 0; $limit = 72
    foreach ($ch in $line.ToCharArray()) {
        $n = [Text.Encoding]::UTF8.GetByteCount([string]$ch)
        if ($len + $n -gt $limit) {
            [void]$out.Append($sb.ToString()).Append("`r`n ")
            $sb.Clear() | Out-Null; $len = 0; $limit = 71
        }
        [void]$sb.Append($ch); $len += $n
    }
    [void]$out.Append($sb.ToString()).Append("`r`n")
    $out.ToString()
}
$manifestLines = @(
    'Manifest-Version: 1.0',
    "OpenIDE-Module: $cnb",
    "OpenIDE-Module-Specification-Version: $Version",
    'OpenIDE-Module-Implementation-Version: 1',
    'OpenIDE-Module-Name: sLLM Browser Agent',
    'OpenIDE-Module-Short-Description: Chat with an LLM about browser artifacts (OpenAI-compatible server)',
    'OpenIDE-Module-Display-Category: Autopsy',
    'OpenIDE-Module-Layer: org/sllm/autopsy/layer.xml',
    'OpenIDE-Module-Public-Packages: -',
    'OpenIDE-Module-Java-Dependencies: Java > 17',
    "OpenIDE-Module-Module-Dependencies: $deps",
    'AutoUpdate-Show-In-Client: true'
)
$manifest = ($manifestLines | ForEach-Object { Format-ManifestLine $_ }) -join ''

# ---- jar: MANIFEST.MF 를 맨 앞에
$jarPath = Join-Path $build $jarName
$fs = [IO.File]::Open($jarPath, 'Create')
$zip = New-Object IO.Compression.ZipArchive($fs, [IO.Compression.ZipArchiveMode]::Create)
function Add-Entry($zip, [string]$name, [byte[]]$bytes) {
    $e = $zip.CreateEntry($name)
    $s = $e.Open(); $s.Write($bytes, 0, $bytes.Length); $s.Close()
}
Add-Entry $zip 'META-INF/MANIFEST.MF' ([Text.Encoding]::UTF8.GetBytes($manifest))
Get-ChildItem $classes -Recurse -File | ForEach-Object {
    $rel = $_.FullName.Substring($classes.Length + 1).Replace('\', '/')
    Add-Entry $zip $rel ([IO.File]::ReadAllBytes($_.FullName))
}
$zip.Dispose(); $fs.Dispose()

# ---- nbm
$jarSize = (Get-Item $jarPath).Length
$esc = { param($s) [Security.SecurityElement]::Escape($s) }
$infoXml = @"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE module PUBLIC "-//NetBeans//DTD Autoupdate Module Info 2.5//EN" "http://www.netbeans.org/dtds/autoupdate-info-2_5.dtd">
<module codenamebase="$cnb" distribution="" downloadsize="$jarSize" homepage="" moduleauthor="" needsrestart="false" releasedate="$(Get-Date -Format 'yyyy/MM/dd')">
  <manifest AutoUpdate-Show-In-Client="true" OpenIDE-Module="$cnb" OpenIDE-Module-Display-Category="Autopsy" OpenIDE-Module-Implementation-Version="1" OpenIDE-Module-Java-Dependencies="$(& $esc 'Java > 17')" OpenIDE-Module-Module-Dependencies="$(& $esc $deps)" OpenIDE-Module-Name="sLLM Browser Agent" OpenIDE-Module-Short-Description="Chat with an LLM about browser artifacts (OpenAI-compatible server)" OpenIDE-Module-Specification-Version="$Version"/>
</module>
"@
$configXml = @"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE module PUBLIC "-//NetBeans//DTD Module Status 1.0//EN"
                        "http://www.netbeans.org/dtds/module-status-1_0.dtd">
<module name="$cnb">
    <param name="autoload">false</param>
    <param name="eager">false</param>
    <param name="enabled">true</param>
    <param name="jar">modules/$jarName</param>
    <param name="reloadable">false</param>
</module>
"@
$nbmPath = Join-Path $build 'org-sllm-autopsy.nbm'
$fs = [IO.File]::Open($nbmPath, 'Create')
$zip = New-Object IO.Compression.ZipArchive($fs, [IO.Compression.ZipArchiveMode]::Create)
Add-Entry $zip 'Info/info.xml' ([Text.Encoding]::UTF8.GetBytes($infoXml))
Add-Entry $zip "netbeans/modules/$jarName" ([IO.File]::ReadAllBytes($jarPath))
Add-Entry $zip 'netbeans/config/Modules/org-sllm-autopsy.xml' ([Text.Encoding]::UTF8.GetBytes($configXml))
$zip.Dispose(); $fs.Dispose()

Write-Host "의존 모듈: $deps"
Write-Host "완료: $nbmPath"
