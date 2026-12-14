# Autopsy 에 플러그인을 설치(또는 제거)한다. Autopsy 를 닫고 실행한다.
#   .\install.ps1                      # build\org-sllm-autopsy.nbm 이 없으면 먼저 빌드
#   .\install.ps1 -Nbm .\org-sllm-autopsy.nbm   # 받은 .nbm 으로 설치(JDK 불필요)
#   .\install.ps1 -Uninstall
# 설치 위치: Autopsy 사용자 폴더(기본 %APPDATA%\autopsy). Autopsy 의 Tools > Plugins 로 설치한 것과 같다.
param(
    [string]$Nbm = '',
    [string]$UserDir = (Join-Path $env:APPDATA 'autopsy'),
    [string]$AutopsyDir = '',
    [switch]$Uninstall,
    [switch]$Force   # Autopsy 가 켜져 있어도 진행(다른 사용자 폴더에 설치할 때)
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

$files = @('modules\org-sllm-autopsy.jar', 'config\Modules\org-sllm-autopsy.xml', 'update_tracking\org-sllm-autopsy.xml')

if (-not $Force -and (Get-Process autopsy64 -ErrorAction SilentlyContinue)) {
    throw 'Autopsy 가 실행 중입니다. 닫은 뒤 다시 실행하세요.'
}

if ($Uninstall) {
    foreach ($f in $files) {
        $p = Join-Path $UserDir $f
        if (Test-Path $p) { Remove-Item -Force $p; Write-Host "삭제: $p" }
    }
    Write-Host '제거했습니다.'
    exit 0
}

if (-not $Nbm) {
    $Nbm = Join-Path $PSScriptRoot 'build\org-sllm-autopsy.nbm'
    if (-not (Test-Path $Nbm)) {
        $buildArgs = @{}
        if ($AutopsyDir) { $buildArgs.AutopsyDir = $AutopsyDir }
        & (Join-Path $PSScriptRoot 'build.ps1') @buildArgs
    }
}
if (-not (Test-Path $Nbm)) { throw ".nbm 을 찾을 수 없습니다: $Nbm" }

$zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path $Nbm))
try {
    foreach ($e in $zip.Entries) {
        if (-not $e.FullName.StartsWith('netbeans/') -or -not $e.Name) { continue }
        $dst = Join-Path $UserDir ($e.FullName.Substring('netbeans/'.Length))
        New-Item -ItemType Directory -Force (Split-Path $dst) | Out-Null
        [IO.Compression.ZipFileExtensions]::ExtractToFile($e, $dst, $true)
        Write-Host "설치: $dst"
    }
} finally { $zip.Dispose() }

Write-Host ''
Write-Host '완료. Autopsy 를 켜고 케이스를 연 뒤 Tools > sLLM 브라우저 분석.'
