$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$destination = Join-Path $PSScriptRoot 'unicorn\x64'
$archive = Join-Path $root 'target\unicorn-2.1.4-windows-msvc64-shared.7z'
$expected = '129f3741d033d86d60784392048e2fdcefeb9f01f5e0ff44456d9d0a82a41ce6'
New-Item -ItemType Directory -Force (Split-Path -Parent $archive), $destination | Out-Null
if (!(Test-Path -LiteralPath $archive) -or (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $expected) {
    & curl.exe -fL --retry 2 -o $archive 'https://github.com/unicorn-engine/unicorn/releases/download/2.1.4/windows-msvc64-shared.7z'
    if ($LASTEXITCODE -ne 0) { throw 'Unicorn download failed' }
}
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $expected) { throw 'Unicorn archive SHA-256 mismatch' }
$temporary = Join-Path ([System.IO.Path]::GetTempPath()) ('oldframe-unicorn-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $temporary | Out-Null
try {
    & tar.exe -xf $archive -C $temporary
    if ($LASTEXITCODE -ne 0) {
        $sevenZip = Get-Command 7z.exe -ErrorAction SilentlyContinue
        if (!$sevenZip) { throw 'Windows tar could not extract the release. Install 7-Zip and add 7z.exe to PATH, then retry.' }
        & $sevenZip.Source x $archive "-o$temporary" -y
        if ($LASTEXITCODE -ne 0) { throw 'Unicorn extraction failed' }
    }
    $libraries = @(Get-ChildItem -LiteralPath $temporary -Recurse -File | Where-Object { $_.Name -in @('unicorn.dll', 'unicorn2.dll') })
    $libraries = @($libraries | Where-Object {
        $bytes = [System.IO.File]::ReadAllBytes($_.FullName)
        if ($bytes.Length -lt 64 -or [BitConverter]::ToUInt16($bytes, 0) -ne 0x5a4d) { return $false }
        $pe = [BitConverter]::ToInt32($bytes, 60)
        return ($pe -ge 0 -and $pe -le ($bytes.Length - 6) -and [BitConverter]::ToUInt32($bytes, $pe) -eq 0x4550 -and [BitConverter]::ToUInt16($bytes, $pe + 4) -eq 0x8664)
    })
    if ($libraries.Count -eq 0) { throw 'No x64 Unicorn DLL found in the verified archive' }
    $hashes = @($libraries | ForEach-Object { (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash } | Sort-Object -Unique)
    if ($hashes.Count -ne 1) { throw 'Multiple distinct x64 Unicorn DLLs found; inspect the official archive' }
    $dll = Join-Path $destination $libraries[0].Name
    Copy-Item -LiteralPath $libraries[0].FullName -Destination $dll -Force
    Write-Host "Installed $dll"
    Get-FileHash -LiteralPath $dll -Algorithm SHA256
} finally {
    Remove-Item -LiteralPath $temporary -Recurse -Force
}
