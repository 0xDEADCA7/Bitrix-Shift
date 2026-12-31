# Checks a packed release: checksums, contents and that Bitrix.exe starts on a clean system.
param([Parameter(Mandatory)][string]$Folder)
$ErrorActionPreference = 'Stop'

$sums = @{}
foreach ($line in Get-Content (Join-Path $Folder 'SHA256SUMS.txt')) {
    $hash, $name = $line -split '  ', 2
    $sums[$name] = $hash
}
$zip = Get-ChildItem $Folder -Filter *.zip
if (@($zip).Count -ne 1) { throw 'Expected exactly one archive' }
$out = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid())
Expand-Archive $zip.FullName $out

$names = (Get-ChildItem $out).Name | Sort-Object
if ("$names" -ne 'Bitrix.exe LICENSE.txt THIRD-PARTY-NOTICES.txt') { throw "Unexpected contents: $names" }
$exe = Join-Path $out 'Bitrix.exe'
foreach ($file in $zip.FullName, $exe) {
    $hash = (Get-FileHash $file -Algorithm SHA256).Hash
    if ($hash -ne $sums[(Split-Path $file -Leaf)]) { throw "Checksum mismatch: $file" }
}

# An unknown helper command exits with code 2 before any window opens.
# With only Windows in PATH, a missing library would fail here.
$path = $env:PATH
$env:PATH = "$env:SystemRoot\System32"
try { $run = Start-Process $exe '--firewall check' -PassThru -Wait } finally { $env:PATH = $path }
if ($run.ExitCode -ne 2) { throw "Bitrix.exe did not start: exit code $($run.ExitCode)" }
"$($zip.Name): OK"
