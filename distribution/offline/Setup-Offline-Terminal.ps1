param([switch] $SystemSetup, [switch] $CheckOnly)

$ErrorActionPreference = 'Stop'
$distro = 'Ubuntu-22.04'
$payloads = Join-Path $PSScriptRoot '依赖'
$wslInstaller = Join-Path $payloads 'wsl.3.0.5.0.x64.msi'
$ubuntuImage = Join-Path $payloads 'ubuntu-22.04.5-wsl-amd64.wsl'
$texFiles = Join-Path $payloads 'TeXLive'
$wsl = Join-Path $env:WINDIR 'System32\wsl.exe'
$msiHash = '2313efc5873e3f8552f42e77f950fabd913c0289078fa89d2100f3421a525eaa'
$imageHash = '4499c4fe257f2fc83145b429ce211a0a43fd590e70d6261ede616210947d9f8f'

function Confirm-Payload($Path, $ExpectedHash) {
    if (!(Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "缺少安装文件 $(Split-Path -Leaf $Path)。请先完整解压 ZIP。"
    }
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $ExpectedHash) {
        throw "安装文件校验失败 $(Split-Path -Leaf $Path)。请重新解压完整的 ZIP。"
    }
}

function Get-DistroVersion {
    $distributions = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss'
    if (Test-Path -LiteralPath $distributions) {
        foreach ($registration in Get-ChildItem -LiteralPath $distributions) {
            $info = Get-ItemProperty -LiteralPath $registration.PSPath
            if ($info.DistributionName -eq $distro) { return [int] $info.Version }
        }
    }
    return 0
}

function Test-ModernWsl {
    return $null -ne (Get-Service -Name 'WslService' -ErrorAction SilentlyContinue)
}

function Confirm-TeXPayloads {
    $manifest = Join-Path $texFiles 'manifest.json'
    $packages = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $manifest -Raw)
    if ($packages.Count -eq 0) { throw 'TeX Live 离线清单为空。' }
    foreach ($item in $packages) {
        if ($item.file -notmatch '^[a-zA-Z0-9_.+%~-]+\.deb$' -or $item.sha256 -notmatch '^[a-fA-F0-9]{64}$') {
            throw 'TeX Live 离线清单格式不正确。'
        }
        Confirm-Payload (Join-Path (Join-Path $texFiles 'packages') $item.file) $item.sha256
    }
}

function Install-TeXLive {
    Confirm-TeXPayloads
    $hostPath = (Resolve-Path -LiteralPath $texFiles).Path
    $report = @(& $wsl -d $distro --user root --exec /usr/bin/wslpath -a $hostPath)
    if ($LASTEXITCODE -ne 0) { throw 'WSL 无法读取 TeX Live 离线包所在目录。' }
    $linuxPath = @($report | ForEach-Object { ($_ -replace '\x00', '').Trim() } | Where-Object { $_.StartsWith('/') })
    if ($linuxPath.Count -ne 1) { throw '无法识别 TeX Live 离线包的 WSL 路径。' }
    Write-Host '正在检查 TeX Live，并从压缩包安装缺少的依赖。'
    & $wsl -d $distro --user root --exec /bin/bash "$($linuxPath[0])/install-texlive.sh" "$($linuxPath[0])/packages"
    if ($LASTEXITCODE -ne 0) { throw "TeX Live 离线安装或验证失败（$LASTEXITCODE）。请查看上方的详细错误。" }
}

function Invoke-SystemSetup {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw '准备 Windows 组件需要管理员权限。请从离线安装入口启动。'
    }

    $platform = Get-WindowsOptionalFeature -Online -FeatureName 'VirtualMachinePlatform'
    if ($platform.State -eq 'EnablePending') { return 3010 }
    if ($platform.State -ne 'Enabled') {
        Write-Host '正在启用 Windows 虚拟机平台。'
        $enabled = Enable-WindowsOptionalFeature -Online -FeatureName 'VirtualMachinePlatform' -All -NoRestart
        if ($enabled.RestartNeeded) { return 3010 }
    }
    if (Test-ModernWsl) {
        Write-Host '已找到 WSL，沿用现有版本。'
        return 0
    }

    Confirm-Payload $wslInstaller $msiHash
    Write-Host '正在从本地安装微软 WSL。'
    $arguments = '/i "{0}" /passive /norestart' -f $wslInstaller
    $installer = Start-Process -FilePath (Join-Path $env:WINDIR 'System32\msiexec.exe') -ArgumentList $arguments -Wait -PassThru
    if ($installer.ExitCode -in 1641, 3010) { return 3010 }
    if ($installer.ExitCode -ne 0) { throw "WSL 安装失败，Windows Installer 返回 $($installer.ExitCode)。" }
    return 0
}

try {
    if ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() -ne 'X64') {
        throw '本包适用于 x64 Windows。'
    }
    if ($CheckOnly) {
        Confirm-Payload $wslInstaller $msiHash
        Confirm-Payload $ubuntuImage $imageHash
        Confirm-TeXPayloads
        Write-Host 'WSL、Ubuntu 和 TeX Live 安装文件均通过 SHA-256 校验。'
        Write-Host "当前用户的 Ubuntu-22.04 WSL 版本：$(Get-DistroVersion)（0 表示未注册）"
        exit 0
    }
    if ($SystemSetup) { exit (Invoke-SystemSetup) }

    $registered = Get-DistroVersion
    if ($registered -eq 2 -and (Test-ModernWsl)) {
        Write-Host '这台电脑已经有 Ubuntu-22.04（WSL2），沿用原有发行版。'
        Install-TeXLive
        Write-Host '环境准备完成，可以打开桥接软件。'
        exit 0
    }
    if ($registered -ne 0 -and $registered -ne 2) {
        throw '已有同名 Ubuntu-22.04，但它不是 WSL2。请先备份该发行版，再自行决定是否转换到 WSL2。'
    }

    if ($registered -eq 0) { Confirm-Payload $ubuntuImage $imageHash }
    $shell = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $setupArguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -SystemSetup' -f $PSCommandPath
    $setup = Start-Process -FilePath $shell -ArgumentList $setupArguments -Verb RunAs -Wait -PassThru
    if ($setup.ExitCode -eq 3010) {
        Write-Host '请保存手头工作，重启电脑后，再双击同一个安装入口继续。'
        exit 3010
    }
    if ($setup.ExitCode -ne 0) {
        throw "Windows 组件准备失败（$($setup.ExitCode)）。可在管理员 PowerShell 中用 -SystemSetup 运行本脚本查看详细错误。"
    }

    if ((Get-DistroVersion) -eq 0) {
        $location = Join-Path $env:LOCALAPPDATA 'WindowsProjectBridge-Terminal\Ubuntu-22.04'
        if ((Test-Path -LiteralPath $location) -and @(Get-ChildItem -LiteralPath $location -Force).Count) {
            throw "Ubuntu 安装目录已存在且非空：$location。请检查是否有先前的安装，脚本不会覆盖这些文件。"
        }
        New-Item -ItemType Directory -Path $location -Force | Out-Null
        Write-Host '正在为当前 Windows 账号离线导入 Ubuntu 22.04。'
        & $wsl --import $distro $location $ubuntuImage --version 2
        if ($LASTEXITCODE -ne 0) { throw "Ubuntu 导入失败，WSL 返回 $LASTEXITCODE。" }
    }
    if ((Get-DistroVersion) -ne 2) { throw '未检测到可用的 Ubuntu-22.04（WSL2）。' }
    Install-TeXLive
    Write-Host '环境安装完成。打开 WindowsProjectBridge 文件夹里的 WindowsProjectBridge.exe 即可。'
    exit 0
} catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    if ($SystemSetup) { [void] (Read-Host '按 Enter 返回') }
    exit 1
}
