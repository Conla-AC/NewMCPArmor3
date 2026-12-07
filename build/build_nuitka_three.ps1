param(
    [string]$Python = 'python',
    [ValidateSet('CLI', 'EasyUI')]
    [string[]]$Targets = @('CLI', 'EasyUI'),
    [string]$Python27Home = '',
    [string]$Python38Home = '',
    [switch]$StageOnly
)
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$Work = Join-Path $Root 'build\nuitka_release'
$Release = Join-Path $Root 'Pack_Nuitka_Enigma_Input'
$Runtime = Join-Path $Root 'runtimes'
$Builder = Join-Path $PSScriptRoot 'prepare_runtime_pack.py'
if (-not (Test-Path -LiteralPath (Join-Path $Runtime 'manifest.json'))) {
    if (-not $Python27Home -or -not $Python38Home) {
        throw 'Missing runtimes pack. Release maintainer: supply trusted -Python27Home and -Python38Home once; end users do not install Python.'
    }
    & $Python $Builder --source-root $Root --python27-home $Python27Home --python38-home $Python38Home
    if ($LASTEXITCODE -ne 0) { throw 'Private runtime preparation failed' }
}
# Workers load version-neutral source, not the Python 3.13 host binary package.
& $Python $Builder --source-root $Root --refresh-worker --verify
if ($LASTEXITCODE -ne 0) { throw 'Bundled runtime verification failed' }
New-Item -ItemType Directory -Force -Path $Work, $Release | Out-Null
if (-not $StageOnly) {
    $common = @('-m', 'nuitka', '--onefile', '--standalone', '--assume-yes-for-downloads',
                ('--output-dir=' + $Work), '--include-package=MCP_Armor_Src')
    foreach ($Target in $Targets) {
        if ($Target -eq 'CLI') {
            $Entry = Join-Path $Root 'main.py'; $Name = '01_MCPArmor_CLI.exe'
            $extra = @('--windows-console-mode=force')
        } else {
            $Entry = Join-Path $Root 'MCP_Armor_Easy_UI\main.py'; $Name = '03_MCPArmor_Easy_UI.exe'
            $extra = @('--windows-console-mode=disable', '--enable-plugin=tk-inter',
                       '--include-package=MCP_Armor_Easy_UI',
                       ('--include-data-dir=' + (Join-Path $Root 'MCP_Armor_Easy_UI\assets') + '=MCP_Armor_Easy_UI/assets'))
        }
        $nuitkaArgs = $common + $extra + @('--output-filename=' + $Name, $Entry)
        & $Python @nuitkaArgs
        if ($LASTEXITCODE -ne 0) { throw "Nuitka failed: $Target" }
        Copy-Item -LiteralPath (Join-Path $Work $Name) -Destination (Join-Path $Release $Name) -Force
    }
}
# Always refresh the adjacent runtime tree for CLI and EasyUI. No worker EXE
# ABI or hand-filled version interpreter path is needed in the installed app.
Copy-Item -LiteralPath $Runtime -Destination $Release -Recurse -Force
if (Test-Path -LiteralPath (Join-Path $Root 'i.txt')) {
    Copy-Item -LiteralPath (Join-Path $Root 'i.txt') -Destination $Release -Force
}
& $Python $Builder --source-root $Release --verify
if ($LASTEXITCODE -ne 0) { throw 'Staged release runtime verification failed' }
Get-ChildItem -LiteralPath $Release -File -Recurse | Where-Object { $_.Name -ne 'SHA256.txt' } | Sort-Object FullName | ForEach-Object {
    $hash = Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName
    $relative = $_.FullName.Substring($Release.Length + 1)
    '{0}  {1}  {2}' -f $hash.Hash, $_.Length, $relative
} | Set-Content -LiteralPath (Join-Path $Release 'SHA256.txt') -Encoding ascii
Write-Host "Release runtime pack staged and verified: $Release"
