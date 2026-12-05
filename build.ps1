param([string] $PythonExecutable = (Join-Path $PSScriptRoot '.venv\Scripts\python.exe'))

$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot 'src'
$scratch = Join-Path $PSScriptRoot '.build'
$output = Join-Path $PSScriptRoot 'dist'
New-Item -ItemType Directory -Path $scratch -Force | Out-Null

& $PythonExecutable -m PyInstaller --noconfirm --onedir --windowed --name WindowsProjectBridge --distpath $output --workpath (Join-Path $scratch 'work') --specpath $scratch --collect-submodules uvicorn --recursive-copy-metadata mcp (Join-Path $source 'app.py')
if ($LASTEXITCODE -ne 0) { throw "PyInstaller 失败（退出码 $LASTEXITCODE）。" }

$app = Join-Path $output 'WindowsProjectBridge'
foreach ($asset in 'localhost-run.known_hosts','project-bwrap') {
    Copy-Item -LiteralPath (Join-Path $source $asset) -Destination $app
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'third-party') -Destination $app -Recurse -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'README.md') -Destination $app
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'LICENSE') -Destination $app
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'docs') -Destination $app -Recurse -Force
Set-Content -LiteralPath (Join-Path $app 'portable.flag') -Value 'Windows Project Bridge portable mode' -Encoding ascii
Compress-Archive -LiteralPath $app -DestinationPath (Join-Path $output 'WindowsProjectBridge-portable-x64.zip') -CompressionLevel Optimal -Force
