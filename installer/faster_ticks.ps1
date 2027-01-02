# Victoria 3 Ultimate Optimization: installs, starts and removes the mods, verified 13-file recipe,
# and optional native C++20/AVX2 engine optimizer. Needs no administrator rights.
#   Install    rebuilds the verified 13-file d84 script mods (pure PowerShell + SHA-256), installs
#              Tick Pacing and the SHA-256-verified native optimizer, and adds a desktop shortcut
#   Start      switches the safe mods on and starts Victoria 3 directly (via native optimizer on 1.15.3)
#   Uninstall  removes everything that Install added
# It never changes the game's own files, your saves or your playsets.
param(
    [ValidateSet('Install', 'Start', 'Uninstall')] [string]$Action = 'Install',
    [string]$UserDir = (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'Paradox Interactive\Victoria 3'),
    [string]$GameDir,
    [string]$Desktop = [Environment]::GetFolderPath('Desktop'),
    [string]$LocalNativeDir,
    [switch]$SkipNativeDownload,
    [switch]$NoLaunch          # for tests: prepare everything, but do not start the game
)
$ErrorActionPreference = 'Stop'
$TestedVersion = '1.15.3'
$TestedBuild = '95a042d0b25'
$BaseMods = [ordered]@{
    'v3_tick_pacing'       = 'v3infra.claude.tick_pacing'
    'v3_zero_content_perf' = 'com.v3infra.antigravity.zero_content_perf'
}
$RecipeMods = [ordered]@{
    'v3_support_order'  = 'v3infra.codex.supportorder'
    'v3_progress_index' = 'v3infra.codex.progressindex'
}
$AllMods = [ordered]@{
    'v3_tick_pacing'       = 'v3infra.claude.tick_pacing'
    'v3_zero_content_perf' = 'com.v3infra.antigravity.zero_content_perf'
    'v3_support_order'     = 'v3infra.codex.supportorder'
    'v3_progress_index'    = 'v3infra.codex.progressindex'
}
$ReleaseTag = 'v2.0-native'
$ReleaseBase = "https://github.com/YJLi-new/Victoria-3-Ultimate-Optimization/releases/download/$ReleaseTag"
$ExpectedNativeSha256 = [ordered]@{
    'v3opt_proto.dll'     = 'a2fa424f21d80c282ab37795c1fa447ac93f3175cf6f20818bc08d1ea5d8287e'
    'v3_mem_launcher.exe' = '30193a66f56ee7c119fcc428dcb2c724fd5cab07a54e2d10a39afe8f273524f5'
}
$Title = 'Victoria 3 Ultimate Optimization'      # the name people see
# The project was called Faster Ticks at first. The folders keep that name, so that updating and uninstalling still find them.
$OwnDir = Join-Path $UserDir 'faster_ticks'
$OwnName = 'Victoria 3 Faster Ticks'                # mod folder next to the game or in ProgramData
$Note = Join-Path $OwnDir 'mod_folder.txt'          # where Install put the mods
$LoadFile = Join-Path $UserDir 'content_load.json'
$Link = Join-Path $Desktop "$Title.lnk"
$OldLink = Join-Path $Desktop 'Victoria 3 (Faster Ticks).lnk'      # made by earlier releases
$Chinese = [Globalization.CultureInfo]::CurrentUICulture.Name -like 'zh*'

function Select-Text($en, $zh) { if ($Chinese) { $zh } else { $en } }

# Unlike Join-Path, this also works for a drive that is not connected.
function Join-Any($a, $b) { [IO.Path]::Combine($a, $b) }

function Show-Message($text) {
    Add-Type -AssemblyName System.Windows.Forms
    [void][Windows.Forms.MessageBox]::Show($text, $Title)
}

function Get-BytesSha256([byte[]]$bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($bytes)
        return ([BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
    } finally { $sha.Dispose() }
}

function Get-FileSha256Lower([string]$path) {
    return (Get-BytesSha256 ([IO.File]::ReadAllBytes($path)))
}

# The 'common' folder of every Steam library.
function Get-Libraries {
    if ($GameDir) { return (Split-Path $GameDir) }
    $steam = (Get-ItemProperty 'HKCU:\Software\Valve\Steam' -ErrorAction SilentlyContinue).SteamPath
    if (-not $steam) { $steam = (Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Valve\Steam' -ErrorAction SilentlyContinue).InstallPath }
    if (-not $steam) { return }
    $libraries = @($steam)
    $list = Join-Any $steam 'steamapps\libraryfolders.vdf'
    if (Test-Path -LiteralPath $list) {
        $libraries += [regex]::Matches([IO.File]::ReadAllText($list), '"path"\s+"([^"]+)"') | ForEach-Object { $_.Groups[1].Value.Replace('\\', '\') }
    }
    $libraries | ForEach-Object { Join-Any $_ 'steamapps\common' }
}

function Find-Game {
    if ($GameDir) { return $GameDir }
    foreach ($l in (Get-Libraries)) {
        $dir = Join-Any $l 'Victoria 3'
        if (Test-Path -LiteralPath (Join-Any $dir 'binaries\victoria3.exe')) { return $dir }
    }
}

function Get-GameVersion($dir) {
    try { ([IO.File]::ReadAllText((Join-Path $dir 'launcher\launcher-settings.json')) | ConvertFrom-Json).rawVersion } catch { '' }
}

function Test-OurMod($path) {
    # True only for a folder whose metadata carries one of our known mod ids.
    $meta = Join-Any $path '.metadata\metadata.json'
    if (-not (Test-Path -LiteralPath $meta)) { return $false }
    try { return @($AllMods.Values) -contains ([IO.File]::ReadAllText($meta) | ConvertFrom-Json).id } catch { return $false }
}

# Victoria 3 finds a mod in any folder, but it cannot open most of the mod's files when the path has
# characters outside plain English, such as a Chinese Documents folder. Every game file that the mod
# replaces is then lost and the game breaks. In that case the mods go next to the game instead.
function Test-PlainPath($path) { $path -cnotmatch '[^\x20-\x7e]' }      # case-sensitive, or a Turkish I would pass

function Get-ModFolders($game) {
    @(Join-Any $UserDir 'mod'; Join-Any (Split-Path $game) $OwnName; Join-Any $env:ProgramData $OwnName) | Where-Object { Test-PlainPath $_ }
}

function New-ModFolder($game) {
    foreach ($folder in (Get-ModFolders $game)) {
        try {
            [void][IO.Directory]::CreateDirectory($folder)
            $probe = Join-Any $folder 'faster_ticks_write_test.tmp'
            [IO.File]::WriteAllText($probe, ''); [IO.File]::Delete($probe)
            return $folder
        } catch { }   # not writable: try the next one
    }
    throw (Select-Text 'No folder with a plain English path was found for the mods.' '没有找到可以存放 mod 的纯英文路径。')
}

function Get-NotedFolder { if (Test-Path -LiteralPath $Note) { [IO.File]::ReadAllText($Note).Trim() } }

# The folder that holds our installed mods: the one noted by Install or, if Documents or the game has moved, another usual one.
function Find-ModFolder($game) {
    foreach ($folder in @(Get-NotedFolder; Get-ModFolders $game)) {
        if (-not $folder -or -not (Test-PlainPath $folder)) { continue }
        if (-not (Test-OurMod (Join-Any $folder 'v3_tick_pacing'))) { continue }
        $hasRecipe = (Test-OurMod (Join-Any $folder 'v3_support_order')) -and (Test-OurMod (Join-Any $folder 'v3_progress_index'))
        $hasLegacy = Test-OurMod (Join-Any $folder 'v3_zero_content_perf')
        if ($hasRecipe -or $hasLegacy) { return $folder }
    }
    throw (Select-Text 'The mods were not found. Please run install.bat again.' '没有找到 mod，请重新运行 install.bat。')
}

# Removes our mods and native binaries wherever an installation can have put them. Foreign folders are left alone.
function Remove-OurMods($keep) {
    $folders = @()
    foreach ($f in @(Join-Any $UserDir 'mod'; Get-NotedFolder; Get-Libraries | ForEach-Object { Join-Any $_ $OwnName }; Join-Any $env:ProgramData $OwnName)) {
        if ($f -and $folders -notcontains $f) { $folders += $f }
    }
    foreach ($folder in $folders) {
        foreach ($name in $AllMods.Keys) {
            $path = Join-Any $folder $name
            $old = "$path.faster_ticks_old"
            if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Recurse -Force }
            if (-not (Test-Path -LiteralPath $path)) { continue }
            if (-not (Test-OurMod $path)) { Write-Warning (Select-Text "The folder $path belongs to something else. It was left alone." "文件夹 $path 不是本 mod 的，没有改动它。"); continue }
            # Renamed first: Windows refuses that while a file inside is open, so nothing is left half deleted.
            [IO.Directory]::Move($path, $old)
            Remove-Item -LiteralPath $old -Recurse -Force
        }
        $nativeBin = Join-Any $folder 'native_bin'
        if ((Test-Path -LiteralPath $nativeBin) -and ((Test-Path -LiteralPath (Join-Any $nativeBin 'v3opt_proto.dll')) -or (Test-Path -LiteralPath (Join-Any $nativeBin 'v3_mem_launcher.exe')))) {
            $oldBin = "$nativeBin.faster_ticks_old"
            if (Test-Path -LiteralPath $oldBin) { Remove-Item -LiteralPath $oldBin -Recurse -Force }
            [IO.Directory]::Move($nativeBin, $oldBin)
            Remove-Item -LiteralPath $oldBin -Recurse -Force
        }
        $nativeLogs = Join-Any $folder 'native_logs'
        if (Test-Path -LiteralPath $nativeLogs) {
            Remove-Item -LiteralPath $nativeLogs -Recurse -Force -ErrorAction SilentlyContinue
        }
        if ($folder -ne $keep -and (Split-Path $folder -Leaf) -eq $OwnName -and (Test-Path -LiteralPath $folder) -and -not (Get-ChildItem -LiteralPath $folder -Force)) {
            Remove-Item -LiteralPath $folder
        }
    }
}

# Pure PowerShell 5.1 SHA-256 reconstruction of the verified 13-file d84 script pair (zero Python required).
function Split-RawLinesKeepEnds([byte[]]$raw) {
    $lines = New-Object 'System.Collections.Generic.List[byte[]]'
    $start = 0
    $len = $raw.Length
    for ($i = 0; $i -lt $len; $i++) {
        $b = $raw[$i]
        if ($b -eq 10) {
            $cnt = $i - $start + 1
            $seg = New-Object byte[] $cnt
            [Buffer]::BlockCopy($raw, $start, $seg, 0, $cnt)
            $lines.Add($seg)
            $start = $i + 1
        } elseif ($b -eq 13) {
            if (($i + 1) -lt $len -and $raw[$i + 1] -eq 10) { $i++ }
            $cnt = $i - $start + 1
            $seg = New-Object byte[] $cnt
            [Buffer]::BlockCopy($raw, $start, $seg, 0, $cnt)
            $lines.Add($seg)
            $start = $i + 1
        }
    }
    if ($start -lt $len) {
        $cnt = $len - $start
        $seg = New-Object byte[] $cnt
        [Buffer]::BlockCopy($raw, $start, $seg, 0, $cnt)
        $lines.Add($seg)
    }
    return $lines
}

function Apply-RecipeTransform([byte[]]$raw, $spec) {
    if ((Get-BytesSha256 $raw) -cne [string]$spec.original) {
        throw 'Installed vanilla script SHA-256 differs from Victoria 3 1.15.3 (95a042d0b25).'
    }
    $lines = Split-RawLinesKeepEnds $raw
    $out = New-Object 'byte[][]' $lines.Count
    for ($i = 0; $i -lt $lines.Count; $i++) { $out[$i] = $lines[$i] }
    $prev = 0
    foreach ($entry in $spec.replace) {
        $idx = [int]$entry[0]
        $op = $entry[1]
        if ($idx -le $prev -or $idx -gt $lines.Count) { throw "Invalid edit line $idx" }
        if ($op -is [int] -or $op -is [long]) {
            $srcIdx = [int]$op
            if ($srcIdx -lt 1 -or $srcIdx -gt $lines.Count) { throw "Invalid source line $srcIdx" }
            $out[$idx - 1] = $lines[$srcIdx - 1]
        } elseif ($op -is [string]) {
            $out[$idx - 1] = [Text.Encoding]::UTF8.GetBytes($op)
        } else {
            throw 'Unsupported recipe replacement operand'
        }
        $prev = $idx
    }
    $ms = New-Object IO.MemoryStream
    try {
        for ($i = 0; $i -lt $out.Count; $i++) {
            $seg = $out[$i]
            $ms.Write($seg, 0, $seg.Length)
        }
        $result = $ms.ToArray()
    } finally { $ms.Dispose() }
    if ((Get-BytesSha256 $result) -cne [string]$spec.result) {
        throw 'Reconstructed script SHA-256 did not match expected d84 digest.'
    }
    return $result
}

function Build-RecipeMods([string]$game, [string]$recipeFile, [string]$destFolder) {
    if (-not (Test-Path -LiteralPath $recipeFile)) { return $false }
    $gameDataDir = Join-Any $game 'game'
    if (-not (Test-Path -LiteralPath $gameDataDir)) { return $false }

    $writtenDirs = @()
    try {
        $recipes = [IO.File]::ReadAllText($recipeFile, [Text.Encoding]::UTF8) | ConvertFrom-Json
        $staged = [ordered]@{}
        foreach ($pkgName in $RecipeMods.Keys) {
            $pkg = $recipes.PSObject.Properties[$pkgName].Value
            if (-not $pkg) { throw "Missing package $pkgName in progress.json" }
            if ([string]$pkg.version -cne $TestedVersion -or [string]$pkg.build -cne $TestedBuild) {
                throw "Unexpected recipe build $($pkg.version)/$($pkg.build)"
            }
            $destPkg = Join-Any $destFolder $pkgName
            if ((Test-Path -LiteralPath $destPkg) -and -not (Test-OurMod $destPkg)) {
                throw "Foreign folder exists at $destPkg"
            }
            $pkgFiles = [ordered]@{}
            foreach ($prop in $pkg.files.PSObject.Properties) {
                $rel = [string]$prop.Name
                if ($rel -cnotmatch '^common/[a-z0-9_]+/[a-z0-9_]+\.txt$') { throw "Unsafe script path $rel" }
                $srcPath = Join-Any $gameDataDir ($rel.Replace('/', '\'))
                if (-not (Test-Path -LiteralPath $srcPath)) { throw "Missing vanilla script $rel" }
                $pkgFiles[$rel] = Apply-RecipeTransform ([IO.File]::ReadAllBytes($srcPath)) $prop.Value
            }
            $metaBytes = [Text.Encoding]::UTF8.GetBytes([string]$pkg.metadata)
            if ((Get-BytesSha256 $metaBytes) -cne [string]$pkg.metadata_sha256) {
                throw "Metadata SHA-256 mismatch for $pkgName"
            }
            $pkgFiles['.metadata/metadata.json'] = $metaBytes
            $staged[$pkgName] = $pkgFiles
        }
        foreach ($pkgName in $staged.Keys) {
            $destPkg = Join-Any $destFolder $pkgName
            if (Test-Path -LiteralPath $destPkg) { Remove-Item -LiteralPath $destPkg -Recurse -Force }
            [void][IO.Directory]::CreateDirectory($destPkg)
            $writtenDirs += $destPkg
            foreach ($rel in $staged[$pkgName].Keys) {
                $dst = Join-Any $destPkg ($rel.Replace('/', '\'))
                [void][IO.Directory]::CreateDirectory((Split-Path $dst -Parent))
                [IO.File]::WriteAllBytes($dst, $staged[$pkgName][$rel])
            }
        }
        return $true
    } catch {
        foreach ($wd in $writtenDirs) {
            if (Test-Path -LiteralPath $wd) { Remove-Item -LiteralPath $wd -Recurse -Force -ErrorAction SilentlyContinue }
        }
        Write-Warning (Select-Text "Could not rebuild 13-file d84 recipe ($($_.Exception.Message)); falling back to bundled Script Performance mod." "未能重建 13 文件 d84 脚本配方（$($_.Exception.Message)），将自动回退使用内置的 Script Performance 模组。")
        return $false
    }
}

function Find-LocalCmake {
    $cmd = Get-Command cmake.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $vswhere = Join-Any ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $vswhere) {
        $inst = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($inst) {
            $c = Join-Any $inst 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
            if (Test-Path -LiteralPath $c) { return $c }
        }
    }
    return $null
}

function Install-NativeBinaries([string]$repoRoot, [string]$destFolder) {
    $destBin = Join-Any $destFolder 'native_bin'
    $destLogs = Join-Any $destFolder 'native_logs'
    $needFiles = @('v3opt_proto.dll', 'v3_mem_launcher.exe')

    # Priority 1: explicit -LocalNativeDir or already-built native\build\Release
    $localCandidates = @()
    if ($LocalNativeDir) { $localCandidates += $LocalNativeDir }
    $localCandidates += (Join-Any $repoRoot 'native\build\Release')
    foreach ($cand in $localCandidates) {
        if ($cand -and -not ($needFiles | Where-Object { -not (Test-Path -LiteralPath (Join-Any $cand $_)) })) {
            [void][IO.Directory]::CreateDirectory($destBin)
            [void][IO.Directory]::CreateDirectory($destLogs)
            foreach ($f in $needFiles) {
                Copy-Item -LiteralPath (Join-Any $cand $f) -Destination (Join-Any $destBin $f) -Force
            }
            return 'local'
        }
    }

    # Priority 2: download pinned SHA-256-verified binaries from GitHub Release v2.0-native
    if (-not $SkipNativeDownload) {
        $tmpDir = Join-Any ([IO.Path]::GetTempPath()) ("v3opt_dl_" + [Guid]::NewGuid().ToString('N'))
        try {
            [void][IO.Directory]::CreateDirectory($tmpDir)
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            Write-Host (Select-Text "Downloading SHA-256-verified native optimizer ($ReleaseTag)..." "正在从 GitHub Release ($ReleaseTag) 下载并校验原生引擎优化器...")
            foreach ($f in $needFiles) {
                $url = "$ReleaseBase/$f"
                $tmpPath = Join-Any $tmpDir $f
                Invoke-WebRequest -Uri $url -OutFile $tmpPath -UseBasicParsing -TimeoutSec 45
                $actual = Get-FileSha256Lower $tmpPath
                $expect = $ExpectedNativeSha256[$f]
                if ($actual -cne $expect) {
                    throw "SHA-256 mismatch for $f (expected $expect, got $actual)"
                }
            }
            [void][IO.Directory]::CreateDirectory($destBin)
            [void][IO.Directory]::CreateDirectory($destLogs)
            foreach ($f in $needFiles) {
                Copy-Item -LiteralPath (Join-Any $tmpDir $f) -Destination (Join-Any $destBin $f) -Force
            }
            return 'release'
        } catch {
            Write-Warning (Select-Text "Could not download native optimizer ($($_.Exception.Message))." "未能在线下载原生引擎优化器（$($_.Exception.Message)）。")
        } finally {
            if (Test-Path -LiteralPath $tmpDir) { Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }

    # Priority 3: local MSVC + CMake source build fallback (when offline with toolchain installed)
    $nativeSrc = Join-Any $repoRoot 'native'
    $cmake = if (-not $SkipNativeDownload -and (Test-Path -LiteralPath (Join-Any $nativeSrc 'CMakeLists.txt'))) { Find-LocalCmake } else { $null }
    if ($cmake) {
        $tmpBuild = Join-Any ([IO.Path]::GetTempPath()) ("v3opt_build_" + [Guid]::NewGuid().ToString('N'))
        try {
            Write-Host (Select-Text 'Building native optimizer locally from source via CMake...' '正在使用本机 CMake 从源码编译原生引擎优化器...')
            & $cmake -S $nativeSrc -B $tmpBuild -G 'Visual Studio 17 2022' -A x64 | Out-Null
            if ($LASTEXITCODE -eq 0) {
                & $cmake --build $tmpBuild --config Release --target v3opt_proto v3_mem_launcher | Out-Null
            }
            $builtDir = Join-Any $tmpBuild 'Release'
            if ($LASTEXITCODE -eq 0 -and -not ($needFiles | Where-Object { -not (Test-Path -LiteralPath (Join-Any $builtDir $_)) })) {
                [void][IO.Directory]::CreateDirectory($destBin)
                [void][IO.Directory]::CreateDirectory($destLogs)
                foreach ($f in $needFiles) {
                    Copy-Item -LiteralPath (Join-Any $builtDir $f) -Destination (Join-Any $destBin $f) -Force
                }
                return 'built'
            }
        } catch { } finally {
            if (Test-Path -LiteralPath $tmpBuild) { Remove-Item -LiteralPath $tmpBuild -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }

    return 'none'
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
    @($data.enabledMods | Where-Object { $_ -and -not ($_.path -and ((Test-OurMod $_.path) -or $AllMods.Contains((Split-Path $_.path -Leaf)))) })
}

function Assert-NotRunning {
    if (Get-Process victoria3 -ErrorAction SilentlyContinue) { throw (Select-Text 'Victoria 3 is running. Close it first.' '《维多利亚 3》正在运行，请先关闭它。') }
}

function Install-Mods {
    Assert-NotRunning
    if (-not (Test-Path -LiteralPath $UserDir)) { throw (Select-Text "Not found: $UserDir`nStart Victoria 3 once, then run this again." "找不到 $UserDir`n请先启动一次《维多利亚 3》，再运行本程序。") }
    $game = Find-Game
    if (-not $game) { throw (Select-Text 'Victoria 3 was not found in your Steam libraries.' '在 Steam 库里没有找到《维多利亚 3》。') }
    $repoRoot = Split-Path $PSScriptRoot
    $source = Join-Any $repoRoot 'mods'
    foreach ($name in $BaseMods.Keys) {
        if (-not (Test-OurMod (Join-Any $source $name))) { throw (Select-Text 'Files are missing. Extract the whole ZIP first.' '文件不完整，请先把整个 ZIP 解压。') }
    }
    $folder = New-ModFolder $game
    foreach ($name in $AllMods.Keys) {
        $path = Join-Any $folder $name
        if ((Test-Path -LiteralPath $path) -and -not (Test-OurMod $path)) {
            throw (Select-Text "The folder $path belongs to something else. Nothing was changed." "文件夹 $path 不是本 mod 的，没有做任何改动。")
        }
    }
    Remove-OurMods $folder
    [void][IO.Directory]::CreateDirectory($OwnDir)
    [IO.File]::WriteAllText($Note, $folder)       # first, so that Uninstall finds the mods even if copying fails
    foreach ($name in $BaseMods.Keys) { Copy-Item -LiteralPath (Join-Any $source $name) -Destination $folder -Recurse -Force }

    $recipeOk = $false
    $recipeFile = Join-Any $repoRoot 'scripts_recipe\progress.json'
    $version = Get-GameVersion $game
    if ($version -eq $TestedVersion -and (Test-Path -LiteralPath $recipeFile)) {
        $recipeOk = Build-RecipeMods $game $recipeFile $folder
    }

    $nativeState = 'none'
    if ($version -eq $TestedVersion) {
        $nativeState = Install-NativeBinaries $repoRoot $folder
    }

    Copy-Item -LiteralPath $PSCommandPath -Destination (Join-Path $OwnDir 'faster_ticks.ps1') -Force

    # Windows cannot save a shortcut directly to a path with letters from another language, so it is made in the mod folder.
    $made = Join-Any $folder 'faster_ticks.lnk'
    $s = (New-Object -ComObject WScript.Shell).CreateShortcut($made)
    $s.TargetPath = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    # The shortcut looks up the Documents folder each time, so it still works after that folder has moved.
    $s.Arguments = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "' +
        "`$p = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'Paradox Interactive\Victoria 3\faster_ticks\faster_ticks.ps1'; " +
        "if (Test-Path -LiteralPath `$p) { & `$p -Action Start } else { (New-Object -ComObject WScript.Shell).Popup('$Title was not found. Please run install.bat again.') }" + '"'
    $s.WorkingDirectory = $env:SystemRoot
    $s.IconLocation = (Join-Path $game 'binaries\victoria3.exe') + ',0'
    $s.Save()
    [IO.File]::Copy($made, $Link, $true); [IO.File]::Delete($made)
    if (Test-Path -LiteralPath $OldLink) { Remove-Item -LiteralPath $OldLink -Force -ErrorAction SilentlyContinue }   # the new one replaces it

    Select-Text 'Installed.' '安装完成。'
    if ($recipeOk) {
        Select-Text '  - Scripts: SHA-256-verified 13-file d84 pack (v3_support_order + v3_progress_index)' '  - 脚本：已通过 SHA-256 核验重建 13 文件 d84 脚本包（v3_support_order + v3_progress_index）'
    } else {
        Select-Text '  - Scripts: bundled Script Performance (v3_zero_content_perf)' '  - 脚本：内置 Script Performance（v3_zero_content_perf）'
    }
    if ($nativeState -ne 'none') {
        Select-Text "  - Native C++20/AVX2 Optimizer: installed ($nativeState, verified mask 4779519)" "  - 原生 C++20/AVX2 引擎优化器：已安装（来源：$nativeState，核验掩码 4779519）"
    } else {
        Select-Text '  - Native C++20/AVX2 Optimizer: not installed (mods only; connect to internet or build native/ and re-run install.bat to enable)' '  - 原生 C++20/AVX2 引擎优化器：未安装（当前仅启用 mod；联网或自行编译 native/ 后重跑 install.bat 即可启用）'
    }
    Select-Text "Start Steam, then play with the desktop shortcut '$Title'." "先打开 Steam，再用桌面上的快捷方式 $Title 进入游戏。"
    if ($version -notlike '1.15.*') {
        Select-Text "Note: your game is version '$version'. All optimizations stay off, because they only fit 1.15." "注意：你的游戏版本是“$version”。所有优化都只适合 1.15，所以本次均不启用。"
    } elseif ($version -ne $TestedVersion) {
        Select-Text "Note: your game is version '$version'. The 1.15.3 script pack and native optimizer stay off; only Tick Pacing stays on." "注意：你的游戏版本是“$version”。1.15.3 脚本包和原生优化器不会启用，仅保留 Tick Pacing。"
    }
}

function Start-Game {
    Assert-NotRunning
    $game = Find-Game
    if (-not $game) { throw (Select-Text 'Victoria 3 was not found in your Steam libraries.' '在 Steam 库里没有找到《维多利亚 3》。') }
    if (-not $NoLaunch -and -not (Get-Process steam -ErrorAction SilentlyContinue)) { throw (Select-Text 'Steam is not running. Start Steam first.' 'Steam 没有运行，请先打开 Steam。') }
    $folder = Find-ModFolder $game
    $version = Get-GameVersion $game
    $data = Read-LoadFile
    $others = @(Get-OtherMods $data)

    $hasRecipe = (Test-OurMod (Join-Any $folder 'v3_support_order')) -and (Test-OurMod (Join-Any $folder 'v3_progress_index'))
    $hasLegacy = Test-OurMod (Join-Any $folder 'v3_zero_content_perf')
    $launcherExe = Join-Any $folder 'native_bin\v3_mem_launcher.exe'
    $protoDll = Join-Any $folder 'native_bin\v3opt_proto.dll'
    $hasNative = (Test-Path -LiteralPath $launcherExe) -and (Test-Path -LiteralPath $protoDll)

    # Script mods were checked against the plain game only. With another mod that changes
    # rules, or with another game version, script mods stay off.
    $rules = @($others | Where-Object { -not $_.path -or (Test-Path -LiteralPath (Join-Any $_.path 'common')) -or (Test-Path -LiteralPath (Join-Any $_.path 'events')) })
    $use = @()
    if ($version -like '1.15.*') { $use += 'v3_tick_pacing' }
    if ($version -eq $TestedVersion -and -not $rules) {
        if ($hasRecipe) {
            $use += 'v3_support_order'
            $use += 'v3_progress_index'
        } elseif ($hasLegacy) {
            $use += 'v3_zero_content_perf'
        }
    }
    $useNative = ($version -eq $TestedVersion) -and $hasNative

    # Our mods come first, so that any other mod wins where files overlap.
    Save-LoadFile $data (@($use | ForEach-Object { [pscustomobject]@{ path = (Join-Any $folder $_) } }) + $others)
    if (-not $use -and -not $useNative -and -not $NoLaunch) {
        Show-Message (Select-Text "Your game is version '$version'. These optimizations only fit 1.15, so the game starts without them. Please look for a newer release." "你的游戏版本是“$version”。这些优化只适合 1.15，所以这次不启用。请查看是否有新版本。")
    }
    if ($NoLaunch) {
        "would start $game with: $($use -join ', '); native: $useNative; other mods: $($others.Count)"
        return
    }

    $exePath = Join-Path $game 'binaries\victoria3.exe'
    $binDir = Join-Path $game 'binaries'
    if ($useNative) {
        $nativeLogs = Join-Any $folder 'native_logs'
        [void][IO.Directory]::CreateDirectory($nativeLogs)
        $psi = New-Object Diagnostics.ProcessStartInfo
        $psi.FileName = $launcherExe
        $psi.Arguments = "--play-mode --exe `"$exePath`" --dll `"$protoDll`" --work-dir `"$binDir`" -- -gdpr-compliant --random_log_override=0"
        $psi.WorkingDirectory = Split-Path $launcherExe -Parent
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.EnvironmentVariables['V3OPT_PROTO_MODE'] = 'tick_burst'
        $psi.EnvironmentVariables['V3OPT_BURST_POLICY'] = 'multiday'
        $psi.EnvironmentVariables['V3OPT_BURST_MAX_TICKS'] = '200'
        $psi.EnvironmentVariables['V3OPT_BURST_BUDGET_MS'] = '2000'
        $psi.EnvironmentVariables['V3OPT_MAIN_SYNC_SLEEP_MS'] = '0'
        $psi.EnvironmentVariables['V3OPT_MAIN_LOCK_PACE_MS'] = '60'
        $psi.EnvironmentVariables['V3OPT_MAIN_LOCK_SKIP_MS'] = '0'
        $psi.EnvironmentVariables['V3OPT_MAIN_LOCK_SKIP_MODE'] = '0'
        $psi.EnvironmentVariables['V3OPT_FAST_HOOKS'] = '4779519'
        $psi.EnvironmentVariables['V3OPT_PROFILE_DAG'] = '0'
        $psi.EnvironmentVariables['V3OPT_PROFILE_CMDS'] = '0'
        $psi.EnvironmentVariables['V3OPT_CPU_SAMPLE'] = '0'
        $psi.EnvironmentVariables['V3OPT_PROTO_LOG_DIR'] = $nativeLogs
        $proc = [Diagnostics.Process]::Start($psi)
        $proc.WaitForExit()
        if ($proc.ExitCode -ne 0) {
            throw (Select-Text "Native launcher failed (exit code $($proc.ExitCode)). Check Windows Defender / antivirus exclusions for $launcherExe, or re-run install.bat." "原生启动器启动失败（退出码 $($proc.ExitCode)）。请检查 Windows 安全中心/杀毒软件是否拦截了 $launcherExe，或重新运行 install.bat。")
        }
    } else {
        Start-Process $exePath -ArgumentList '-gdpr-compliant', '--random_log_override=0' -WorkingDirectory $binDir
    }
}

function Uninstall-Mods {
    Assert-NotRunning
    if (Test-Path -LiteralPath $LoadFile) {
        try { $data = Read-LoadFile; Save-LoadFile $data (Get-OtherMods $data) } catch { Write-Warning $_.Exception.Message }
    }
    Remove-OurMods
    foreach ($f in $Note, (Join-Path $OwnDir 'faster_ticks.ps1'), $Link, $OldLink) {
        if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force }
    }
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
