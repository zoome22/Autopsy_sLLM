# 빌드 · 설치 · 시험을 이 스크립트 하나로 한다. 필요: 설치된 Autopsy 4.22 이상(JDK 는 Autopsy 에 든 것을 쓴다).
#   .\build.ps1                     # build\org-sllm-autopsy.nbm 만들기
#   .\build.ps1 -Install            # 만들고 Autopsy 사용자 폴더(autopsy.conf 의 default_userdir)에 설치(Autopsy 를 닫고)
#   .\build.ps1 -Uninstall          # 제거
#   .\build.ps1 -Test               # Autopsy 없이 도는 자체 시험.  -Url http://127.0.0.1:8080 이면 LLM 질문까지
#   -AutopsyDir "D:\Autopsy-4.23.1"  Autopsy 를 못 찾을 때(기본: AUTOPSY_HOME, 없으면 C:\Program Files\Autopsy-* 중 최신)
#   -UserDir "...\autopsy\dev"      사용자 폴더를 직접 정할 때
param(
    [switch]$Install,
    [switch]$Uninstall,
    [switch]$Test,
    [string]$Url = '',
    [string]$AutopsyDir = '',
    [string]$UserDir = '',
    [switch]$Force,   # Autopsy 가 켜져 있어도 설치 · 제거(다른 사용자 폴더일 때)
    [string]$Version = '1.0'
)
$ErrorActionPreference = 'Stop'

# Autopsy 위치: AUTOPSY_HOME, 없으면 Program Files 의 Autopsy-<버전> 중 가장 높은 버전
if (-not $AutopsyDir) {
    if ($env:AUTOPSY_HOME) {
        $AutopsyDir = $env:AUTOPSY_HOME
    } else {
        $AutopsyDir = Get-ChildItem $env:ProgramFiles -Directory -Filter 'Autopsy-*' -ErrorAction SilentlyContinue |
            Sort-Object { try { [version]($_.Name -replace '^Autopsy-', '') } catch { [version]'0.0' } } -Descending |
            Select-Object -First 1 -ExpandProperty FullName
        if (-not $AutopsyDir) { $AutopsyDir = 'C:\Program Files\Autopsy-4.23.1' }
    }
}
# 사용자 폴더: Autopsy 가 실제로 쓰는 곳(etc\autopsy.conf 의 default_userdir, 예: %APPDATA%\autopsy\dev)
if (-not $UserDir) {
    $UserDir = Join-Path $env:APPDATA 'autopsy'
    $conf = Join-Path $AutopsyDir 'etc\autopsy.conf'
    if (Test-Path $conf) {
        $line = Select-String -Path $conf -Pattern '^\s*default_userdir\s*=\s*"?([^"]+)"?' | Select-Object -First 1
        if ($line) {
            $UserDir = $line.Matches[0].Groups[1].Value.Replace('${DEFAULT_USERDIR_ROOT}', (Join-Path $env:APPDATA 'autopsy')).Replace('/', '\')
        }
    }
}
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$root    = $PSScriptRoot
$src     = Join-Path $root 'src'
$build   = Join-Path $root 'build'
$classes = Join-Path $build 'classes'
$cnb     = 'org.sllm.autopsy'
$jarName = 'org-sllm-autopsy.jar'

$nbmPath = Join-Path $build 'org-sllm-autopsy.nbm'
$installed = @('modules\org-sllm-autopsy.jar', 'config\Modules\org-sllm-autopsy.xml', 'update_tracking\org-sllm-autopsy.xml')

function Find-Jdk([string]$tool) {
    $t = (Get-Command $tool -ErrorAction SilentlyContinue).Source
    if (-not $t -and $env:JAVA_HOME -and (Test-Path "$env:JAVA_HOME\bin\$tool.exe")) { $t = "$env:JAVA_HOME\bin\$tool.exe" }
    # Autopsy 에 든 JDK(4.23 의 jre 폴더에는 javac 도 있다)
    if (-not $t -and (Test-Path "$AutopsyDir\jre\bin\$tool.exe")) { $t = "$AutopsyDir\jre\bin\$tool.exe" }
    if (-not $t) { throw "$tool 를 찾을 수 없습니다. JDK 17 이상을 설치하세요(PATH 또는 JAVA_HOME)." }
    $t
}
function Assert-AutopsyClosed {
    if (-not $Force -and (Get-Process autopsy64 -ErrorAction SilentlyContinue)) {
        throw 'Autopsy 가 실행 중입니다. 닫은 뒤 다시 실행하세요.'
    }
}

# ---- 시험: Autopsy · NetBeans API 를 쓰지 않는 클래스만 컴파일해 돌린다
if ($Test) {
    $out = Join-Path $build 'test'
    if (Test-Path $out) { Remove-Item -Recurse -Force $out }
    New-Item -ItemType Directory -Force $out | Out-Null
    $pkg = Join-Path $src 'org\sllm\autopsy'
    $files = @('WebRecord', 'BrowsingDigest', 'BrowsingAnalysis', 'MiniJson', 'LlmClient', 'ChatAgent', 'EngineInstaller', 'SemanticIndex', 'CaseRecord', 'OtherArtifacts', 'Evidence', 'ContextFit', 'ConversationStore', 'CrossRules', 'WebNoise', 'HiddenWeb') |
        ForEach-Object { Join-Path $pkg "$_.java" }
    $files += Join-Path $root 'test\org\sllm\autopsy\SelfTest.java'
    & (Find-Jdk 'javac') -encoding UTF-8 --release 17 -nowarn -d $out @files
    if ($LASTEXITCODE -ne 0) { throw 'javac 실패' }
    [Console]::OutputEncoding = [Text.Encoding]::UTF8
    # 대화 DB 시험용: Autopsy 에 든 sqlite-jdbc (없으면 그 시험만 건너뜀)
    $sqlite = Get-ChildItem "$AutopsyDir\autopsy\modules\ext" -Filter 'sqlite-jdbc-*.jar' -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -Last 1
    $testCp = if ($sqlite) { "$out;$($sqlite.FullName)" } else { $out }
    & (Find-Jdk 'java') '-Dstdout.encoding=UTF-8' -cp $testCp org.sllm.autopsy.SelfTest $Url
    exit $LASTEXITCODE
}

# ---- 제거
if ($Uninstall) {
    Assert-AutopsyClosed
    foreach ($f in $installed) {
        $p = Join-Path $UserDir $f
        if (Test-Path $p) { Remove-Item -Force $p; Write-Host "삭제: $p" }
    }
    Write-Host '제거했습니다.'
    exit 0
}
if ($Install) { Assert-AutopsyClosed }

if (-not (Test-Path "$AutopsyDir\autopsy\modules\org-sleuthkit-autopsy-core.jar")) {
    throw "Autopsy 를 찾을 수 없습니다: $AutopsyDir  (-AutopsyDir 로 지정)"
}
$javac = Find-Jdk 'javac'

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
    (Find-Jar 'org-openide-awt'),
    # 컴파일에만 필요(DirectoryTreeTopComponent 의 상위 타입). 실행 때는 core 모듈이 불러 온다.
    (Find-Jar 'org-openide-explorer')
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
    'OpenIDE-Module-Name: sLLM Analysis Assistant',
    'OpenIDE-Module-Short-Description: Chat with a local LLM about Autopsy case artifacts (OpenAI-compatible server)',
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
  <manifest AutoUpdate-Show-In-Client="true" OpenIDE-Module="$cnb" OpenIDE-Module-Display-Category="Autopsy" OpenIDE-Module-Implementation-Version="1" OpenIDE-Module-Java-Dependencies="$(& $esc 'Java > 17')" OpenIDE-Module-Module-Dependencies="$(& $esc $deps)" OpenIDE-Module-Name="sLLM Analysis Assistant" OpenIDE-Module-Short-Description="Chat with a local LLM about Autopsy case artifacts (OpenAI-compatible server)" OpenIDE-Module-Specification-Version="$Version"/>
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
$fs = [IO.File]::Open($nbmPath, 'Create')
$zip = New-Object IO.Compression.ZipArchive($fs, [IO.Compression.ZipArchiveMode]::Create)
Add-Entry $zip 'Info/info.xml' ([Text.Encoding]::UTF8.GetBytes($infoXml))
Add-Entry $zip "netbeans/modules/$jarName" ([IO.File]::ReadAllBytes($jarPath))
Add-Entry $zip 'netbeans/config/Modules/org-sllm-autopsy.xml' ([Text.Encoding]::UTF8.GetBytes($configXml))
$zip.Dispose(); $fs.Dispose()

Write-Host "의존 모듈: $deps"
Write-Host "완료: $nbmPath"

# ---- 설치: .nbm 의 netbeans/ 아래를 사용자 폴더에 푼다(Tools > Plugins 로 설치한 것과 같다)
if ($Install) {
    $z = [IO.Compression.ZipFile]::OpenRead($nbmPath)
    $put = @()
    try {
        foreach ($e in $z.Entries) {
            if (-not $e.FullName.StartsWith('netbeans/') -or -not $e.Name) { continue }
            $rel = $e.FullName.Substring('netbeans/'.Length)
            $dst = Join-Path $UserDir $rel
            New-Item -ItemType Directory -Force (Split-Path $dst) | Out-Null
            [IO.Compression.ZipFileExtensions]::ExtractToFile($e, $dst, $true)
            $put += $rel
        }
    } finally { $z.Dispose() }

    # Tools > Plugins 로 설치할 때처럼 update_tracking 에 설치한 파일과 CRC 를 적는다.
    # 이전 설치의 기록이 남아 있으면 Autopsy 가 파일을 '바뀐 것' 으로 본다.
    if (-not ('SllmCrc32' -as [type])) {
        Add-Type -TypeDefinition @'
public static class SllmCrc32 {
    public static uint Of(byte[] d) {
        uint c = 0xFFFFFFFF;
        foreach (byte b in d) {
            c ^= b;
            for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (uint)(-(int)(c & 1)));
        }
        return ~c;
    }
}
'@
    }
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $lines = @('<?xml version="1.0" encoding="UTF-8" standalone="no"?>', "<module codename=`"$cnb`">",
        "    <module_version install_time=`"$now`" last=`"true`" origin=`"org-sllm-autopsy.nbm`" specification_version=`"$Version`">")
    foreach ($rel in $put) {
        $crc = [SllmCrc32]::Of([IO.File]::ReadAllBytes((Join-Path $UserDir $rel)))
        $lines += "        <file crc=`"$crc`" name=`"$rel`"/>"
    }
    $lines += '    </module_version>', '</module>'
    $track = Join-Path $UserDir 'update_tracking\org-sllm-autopsy.xml'
    New-Item -ItemType Directory -Force (Split-Path $track) | Out-Null
    [IO.File]::WriteAllText($track, ($lines -join "`n") + "`n", (New-Object Text.UTF8Encoding $false))
    Write-Host "설치: $UserDir  → Autopsy 를 켜고 케이스를 연 뒤 Tools > sLLM 분석 도우미"
}
