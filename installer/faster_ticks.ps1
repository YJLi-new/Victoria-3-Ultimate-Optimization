# Installs, starts and removes the Faster Ticks mods for Victoria 3. Needs no administrator rights.
#   Install    copies the two mods to the game's mod folder and puts a shortcut on the desktop
#   Start      switches the mods on and starts the game directly, without the Paradox launcher
#   Uninstall  removes everything that Install added
# It never changes the game's own files, your saves or your playsets.
param(
    [ValidateSet('Install', 'Start', 'Uninstall')] [string]$Action = 'Install',
    [string]$UserDir = (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'Paradox Interactive\Victoria 3'),
    [string]$GameDir,
    [string]$Desktop = [Environment]::GetFolderPath('Desktop'),
    [switch]$NoLaunch          # for tests: prepare everything, but do not start the game
)
$ErrorActionPreference = 'Stop'
$TestedVersion = '1.15.3'
$Mods = [ordered]@{ 'v3_tick_pacing' = 'v3infra.claude.tick_pacing'; 'v3_zero_content_perf' = 'com.v3infra.antigravity.zero_content_perf' }
$OwnDir = Join-Path $UserDir 'faster_ticks'
$ModDir = Join-Path $UserDir 'mod'
$LoadFile = Join-Path $UserDir 'content_load.json'
$Link = Join-Path $Desktop 'Victoria 3 (Faster Ticks).lnk'
$Chinese = [Globalization.CultureInfo]::CurrentUICulture.Name -like 'zh*'

function Select-Text($en, $zh) { if ($Chinese) { $zh } else { $en } }

# Unlike Join-Path, this also works for a drive that is not connected.
function Join-Any($a, $b) { [IO.Path]::Combine($a, $b) }

function Show-Message($text) {
    Add-Type -AssemblyName System.Windows.Forms
    [void][Windows.Forms.MessageBox]::Show($text, 'Faster Ticks')
}

function Find-Game {
    if ($GameDir) { return $GameDir }
    $steam = (Get-ItemProperty 'HKCU:\Software\Valve\Steam' -ErrorAction SilentlyContinue).SteamPath
    if (-not $steam) { $steam = (Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Valve\Steam' -ErrorAction SilentlyContinue).InstallPath }
    if (-not $steam) { return $null }
    $libraries = @($steam)
    $list = Join-Any $steam 'steamapps\libraryfolders.vdf'
    if (Test-Path -LiteralPath $list) {
        $libraries += [regex]::Matches([IO.File]::ReadAllText($list), '"path"\s+"([^"]+)"') | ForEach-Object { $_.Groups[1].Value.Replace('\\', '\') }
    }
    foreach ($l in $libraries) {
        $dir = Join-Any $l 'steamapps\common\Victoria 3'
        if (Test-Path -LiteralPath (Join-Any $dir 'binaries\victoria3.exe')) { return $dir }
    }
}

function Get-GameVersion($dir) {
    try { ([IO.File]::ReadAllText((Join-Path $dir 'launcher\launcher-settings.json')) | ConvertFrom-Json).rawVersion } catch { '' }
}

function Test-OurMod($path) {
    # True only for a folder whose metadata carries one of our two ids.
    $meta = Join-Any $path '.metadata\metadata.json'
    if (-not (Test-Path -LiteralPath $meta)) { return $false }
    try { return @($Mods.Values) -contains ([IO.File]::ReadAllText($meta) | ConvertFrom-Json).id } catch { return $false }
}

function Remove-OurMods {
    foreach ($name in $Mods.Keys) {
        $path = Join-Path $ModDir $name
        if (-not (Test-Path -LiteralPath $path)) { continue }
        if (-not (Test-OurMod $path)) { throw (Select-Text "The folder $path belongs to something else. Nothing was changed there." "文件夹 $path 不是本 mod 的，没有改动它。") }
        Remove-Item -LiteralPath $path -Recurse -Force
    }
}

function Read-LoadFile {
    $data = $null
    if (Test-Path -LiteralPath $LoadFile) {
        try { $data = [IO.File]::ReadAllText($LoadFile) | ConvertFrom-Json }
        catch { throw (Select-Text "The mod list $LoadFile is damaged. Start the game once from the Paradox launcher, then try again." "mod 列表 $LoadFile 已损坏。请先从 Paradox 启动器启动一次游戏，再重试。") }
    }
    if (-not $data) { $data = [pscustomobject]@{} }
    foreach ($key in 'enabledMods', 'disabledDLC', 'enabledUGC') {
        if (-not $data.PSObject.Properties[$key]) { $data | Add-Member $key @() }
    }
    $data
}

function Save-LoadFile($data, $list) {
    $data.enabledMods = @($list | Where-Object { $_ })
    $text = $data | ConvertTo-Json -Depth 20
    [IO.File]::WriteAllText($LoadFile, $text, (New-Object Text.UTF8Encoding $false))
}

function Get-OtherMods($data) {
    @($data.enabledMods | Where-Object { $_ -and -not ($_.path -and ((Test-OurMod $_.path) -or $Mods.Contains((Split-Path $_.path -Leaf)))) })
}

function Assert-NotRunning {
    if (Get-Process victoria3 -ErrorAction SilentlyContinue) { throw (Select-Text 'Victoria 3 is running. Close it first.' '《维多利亚 3》正在运行，请先关闭它。') }
}

function Install-Mods {
    Assert-NotRunning
    if (-not (Test-Path -LiteralPath $UserDir)) { throw (Select-Text "Not found: $UserDir`nStart Victoria 3 once, then run this again." "找不到 $UserDir`n请先启动一次《维多利亚 3》，再运行本程序。") }
    $game = Find-Game
    if (-not $game) { throw (Select-Text 'Victoria 3 was not found in your Steam libraries.' '在 Steam 库里没有找到《维多利亚 3》。') }
    $source = Join-Path (Split-Path $PSScriptRoot) 'mods'
    foreach ($name in $Mods.Keys) { if (-not (Test-OurMod (Join-Path $source $name))) { throw (Select-Text 'Files are missing. Extract the whole ZIP first.' '文件不完整，请先把整个 ZIP 解压。') } }
    Remove-OurMods
    New-Item -ItemType Directory -Force $ModDir, $OwnDir | Out-Null
    foreach ($name in $Mods.Keys) { Copy-Item -LiteralPath (Join-Path $source $name) -Destination $ModDir -Recurse -Force }
    Copy-Item -LiteralPath $PSCommandPath -Destination (Join-Path $OwnDir 'faster_ticks.ps1') -Force

    $s = (New-Object -ComObject WScript.Shell).CreateShortcut($Link)
    $s.TargetPath = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    # The shortcut looks up the Documents folder each time, so it still works after that folder has moved.
    $s.Arguments = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "' +
        "`$p = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'Paradox Interactive\Victoria 3\faster_ticks\faster_ticks.ps1'; " +
        "if (Test-Path -LiteralPath `$p) { & `$p -Action Start } else { (New-Object -ComObject WScript.Shell).Popup('Faster Ticks was not found. Please run install.bat again.') }" + '"'
    $s.WorkingDirectory = $env:SystemRoot
    $s.IconLocation = (Join-Path $game 'binaries\victoria3.exe') + ',0'
    $s.Save()

    Select-Text 'Installed.' '安装完成。'
    Select-Text 'Start Steam, then play with the desktop shortcut "Victoria 3 (Faster Ticks)".' '先打开 Steam，再用桌面上的“Victoria 3 (Faster Ticks)”快捷方式进入游戏。'
    $version = Get-GameVersion $game
    if ($version -notlike '1.15.*') { Select-Text "Note: your game is version '$version'. Both mods stay off, because they only fit 1.15." "注意：你的游戏版本是“$version”。两个 mod 只适合 1.15，所以都不会启用。" }
    elseif ($version -ne $TestedVersion) { Select-Text "Note: your game is version '$version'. Script Performance stays off, because it only fits $TestedVersion." "注意：你的游戏版本是“$version”。Script Performance 只适合 $TestedVersion，所以不会启用。" }
}

function Start-Game {
    Assert-NotRunning
    $game = Find-Game
    if (-not $game) { throw (Select-Text 'Victoria 3 was not found in your Steam libraries.' '在 Steam 库里没有找到《维多利亚 3》。') }
    if (-not $NoLaunch -and -not (Get-Process steam -ErrorAction SilentlyContinue)) { throw (Select-Text 'Steam is not running. Start Steam first.' 'Steam 没有运行，请先打开 Steam。') }
    $version = Get-GameVersion $game
    $data = Read-LoadFile
    $others = Get-OtherMods $data

    # The script mod was checked against the plain game only. With another mod that changes
    # rules, or with another game version, only Tick Pacing is used.
    $rules = @($others | Where-Object { -not $_.path -or (Test-Path -LiteralPath (Join-Any $_.path 'common')) -or (Test-Path -LiteralPath (Join-Any $_.path 'events')) })
    $use = @()
    if ($version -like '1.15.*') { $use += 'v3_tick_pacing' }
    if ($version -eq $TestedVersion -and -not $rules) { $use += 'v3_zero_content_perf' }

    # Our mods come first, so that any other mod wins where files overlap.
    Save-LoadFile $data (@($use | ForEach-Object { [pscustomobject]@{ path = (Join-Path $ModDir $_) } }) + $others)
    if (-not $use -and -not $NoLaunch) { Show-Message (Select-Text "Your game is version '$version'. These mods only fit 1.15, so the game starts without them. Please look for a newer release." "你的游戏版本是“$version”。这些 mod 只适合 1.15，所以这次不启用。请查看是否有新版本。") }
    if ($NoLaunch) { "would start $game with: $($use -join ', '); other mods: $($others.Count)"; return }
    Start-Process (Join-Path $game 'binaries\victoria3.exe') -ArgumentList '-gdpr-compliant', '--random_log_override=0' -WorkingDirectory (Join-Path $game 'binaries')
}

function Uninstall-Mods {
    Assert-NotRunning
    if (Test-Path -LiteralPath $LoadFile) {
        try { $data = Read-LoadFile; Save-LoadFile $data (Get-OtherMods $data) } catch { Write-Warning $_.Exception.Message }
    }
    Remove-OurMods
    foreach ($f in (Join-Path $OwnDir 'faster_ticks.ps1'), $Link) { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force } }
    if ((Test-Path -LiteralPath $OwnDir) -and -not (Get-ChildItem -LiteralPath $OwnDir -Force)) { Remove-Item -LiteralPath $OwnDir }
    Select-Text 'Removed.' '已卸载。'
}

try {
    switch ($Action) { 'Install' { Install-Mods } 'Start' { Start-Game } 'Uninstall' { Uninstall-Mods } }
} catch {
    if ($Action -eq 'Start' -and -not $NoLaunch) {
        Show-Message $_.Exception.Message
    } else { Write-Host $_.Exception.Message -ForegroundColor Red }
    exit 1
}
