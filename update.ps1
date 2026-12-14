param([string] $InstallDir = (Get-Location).Path)

$ErrorActionPreference = 'Stop'
$repo = 'Dengyanzhao/windows-project-bridge'
$target = Get-Item -LiteralPath $InstallDir
if (!$target.PSIsContainer -or !$target.Parent -or
    ($target.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Choose an existing Windows Project Bridge folder on a local drive.'
}
$install = $target.FullName
$exe = Join-Path $install 'WindowsProjectBridge.exe'
if (!(Test-Path -LiteralPath $exe -PathType Leaf) -or
    !(Test-Path -LiteralPath (Join-Path $install '_internal') -PathType Container)) {
    throw 'InstallDir must contain WindowsProjectBridge.exe and _internal.'
}

$lock = [IO.FileStream]::new((Join-Path $install '.bridge-update.lock'), [IO.FileMode]::OpenOrCreate,
                            [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
try {
    $headers = @{ Accept = 'application/vnd.github+json' }
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -Headers $headers -TimeoutSec 30
    $tag = $release.tag_name
    if ($release.draft -or $release.prerelease -or $tag -notmatch '^v\d+\.\d+\.\d+$') {
        throw 'GitHub did not return a stable Windows Project Bridge release.'
    }
    $name = "WindowsProjectBridge-$tag-portable.zip"
    $assets = @($release.assets | Where-Object { $_.name -ceq $name -and $_.state -eq 'uploaded' })
    if ($assets.Count -ne 1 -or $assets[0].digest -notmatch '^sha256:[a-f0-9]{64}$' -or
        $assets[0].browser_download_url -ine "https://github.com/$repo/releases/download/$tag/$name") {
        throw 'The latest release has no verified portable ZIP.'
    }

    $stage = Join-Path $target.Parent.FullName ('.bridge-update-' + [Guid]::NewGuid().ToString('N'))
    $backup = Join-Path $stage 'backup'
    New-Item -ItemType Directory -Path $stage | Out-Null
    $zip = Join-Path $stage $name
    Write-Host "Downloading $name..."
    Invoke-WebRequest -Uri $assets[0].browser_download_url -OutFile $zip -UseBasicParsing -TimeoutSec 300
    if ((Get-Item -LiteralPath $zip).Length -ne $assets[0].size -or
        (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ine $assets[0].digest.Substring(7)) {
        throw 'The downloaded ZIP failed size or SHA-256 verification.'
    }
    $extract = Join-Path $stage 'new'
    Expand-Archive -LiteralPath $zip -DestinationPath $extract
    $package = Join-Path $extract 'WindowsProjectBridge'
    $files = @(Get-ChildItem -LiteralPath $package -Force)
    if (!(Test-Path -LiteralPath (Join-Path $package 'WindowsProjectBridge.exe') -PathType Leaf) -or
        !(Test-Path -LiteralPath (Join-Path $package '_internal') -PathType Container) -or
        ($files.Name -contains 'data')) {
        throw 'The archive layout did not match the expected portable build.'
    }
    if (!(Test-Path -LiteralPath (Join-Path $install 'portable.flag'))) {
        $files = @($files | Where-Object Name -ne 'portable.flag')
    }
    $files = @($files | Sort-Object @{ Expression = { $_.Name -eq 'WindowsProjectBridge.exe' } }, Name)

    foreach ($process in Get-Process -Name WindowsProjectBridge -ErrorAction SilentlyContinue) {
        if ($process.Path -ine $exe) { continue }
        if (!$process.CloseMainWindow() -or !$process.WaitForExit(12000)) {
            throw 'Close Windows Project Bridge and run this command again.'
        }
    }

    New-Item -ItemType Directory -Path $backup | Out-Null
    $saved = New-Object 'System.Collections.Generic.List[string]'
    $added = New-Object 'System.Collections.Generic.List[string]'
    try {
        foreach ($file in $files) {
            $destination = Join-Path $install $file.Name
            $previous = Get-Item -LiteralPath $destination -Force -ErrorAction SilentlyContinue
            if ($previous) {
                if ($previous.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    throw "Cannot replace a linked entry: $($file.Name)"
                }
                Move-Item -LiteralPath $destination -Destination $backup
                $saved.Add($file.Name)
            }
            Move-Item -LiteralPath $file.FullName -Destination $destination
            $added.Add($file.Name)
        }
    } catch {
        try {
            $added.Reverse()
            foreach ($item in $added) {
                Move-Item -LiteralPath (Join-Path $install $item) -Destination $package
            }
            $saved.Reverse()
            foreach ($item in $saved) {
                Move-Item -LiteralPath (Join-Path $backup $item) -Destination $install
            }
        } catch {
            throw "Update and rollback need attention. Previous files are in $backup."
        }
        throw
    }
    Remove-Item -LiteralPath $zip
    Write-Host "Updated to $tag"
    Write-Host "Open $exe"
    Write-Host "Previous program files: $backup"
} finally {
    $lock.Dispose()
}
