# Autopsy 없이 도는 자체 시험(집계 · 룰 탐지 · 선조회 · 도구). JDK 17 이상만 있으면 된다.
#   .\test.ps1                               # 오프라인 시험
#   .\test.ps1 -Url http://127.0.0.1:8080    # + 떠 있는 LLM 서버에 질문 하나
param([string]$Url = '')
$ErrorActionPreference = 'Stop'

$root = $PSScriptRoot
$out  = Join-Path $root 'build\test'
$pkg  = Join-Path $root 'src\org\sllm\autopsy'
# Autopsy · NetBeans API 를 쓰지 않는 클래스만
$sources = @('WebRecord', 'BrowsingDigest', 'BrowsingAnalysis', 'MiniJson', 'LlmClient', 'ChatAgent') |
    ForEach-Object { Join-Path $pkg "$_.java" }
$sources += Join-Path $root 'test\org\sllm\autopsy\SelfTest.java'

if (-not (Get-Command javac -ErrorAction SilentlyContinue)) { throw 'javac 를 찾을 수 없습니다. JDK 17 이상을 설치하세요.' }
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory -Force $out | Out-Null

& javac -encoding UTF-8 --release 17 -nowarn -d $out @sources
if ($LASTEXITCODE -ne 0) { throw 'javac 실패' }

[Console]::OutputEncoding = [Text.Encoding]::UTF8
& java '-Dstdout.encoding=UTF-8' -cp $out org.sllm.autopsy.SelfTest $Url
exit $LASTEXITCODE
