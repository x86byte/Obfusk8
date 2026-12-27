# Build the demo, the self-test harness and the hello world example.
#
# The build happens in the system temp directory so a test run never modifies
# the working tree. Set K8_VCVARS to an explicit vcvars64.bat path if the
# Visual Studio installer cannot be queried.

$ErrorActionPreference = "Stop"

$obfusk8 = Split-Path -Parent $PSScriptRoot
$transform = Join-Path $obfusk8 "Instrumentation\materialization\transform"
$roundtrip = Join-Path $PSScriptRoot "k8_roundtrip.cpp"
$hello = Join-Path $obfusk8 "EXAMPLES\hello_world.cpp"
$main = Join-Path $obfusk8 "_MAIN\main.cpp"
$build = Join-Path $env:TEMP "obfusk8_selftest"

New-Item -ItemType Directory -Force -Path $build | Out-Null

function Find-VcVars {
    if ($env:K8_VCVARS) {
        if (Test-Path $env:K8_VCVARS) { return $env:K8_VCVARS }
        throw "K8_VCVARS does not exist: $env:K8_VCVARS"
    }

    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $install = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if ($install) {
            $candidate = Join-Path $install "VC\Auxiliary\Build\vcvars64.bat"
            if (Test-Path $candidate) { return $candidate }
        }
    }

    $known = Join-Path $env:ProgramFiles "Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
    if (Test-Path $known) { return $known }

    return $null
}

$vcvars = Find-VcVars

$script:compileCount = 0

function Invoke-Cl {
    param([string]$Arguments)
    $script:compileCount += 1
    $batch = Join-Path $build ("compile_{0}.bat" -f $script:compileCount)
    $lines = @("@echo off")
    if ($vcvars) {
        $lines += "call `"$vcvars`" >nul"
    }
    $lines += "cl $Arguments"
    Set-Content -Path $batch -Value $lines -Encoding ASCII
    & cmd /c $batch
    if ($LASTEXITCODE -ne 0) {
        throw "compiler failed with exit code $LASTEXITCODE"
    }
}

function Find-Python {
    $command = Get-Command python -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    $command = Get-Command py -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA "Programs\Python\Python313\python.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Python\Python312\python.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Python\Python311\python.exe")
    )
    foreach ($candidate in $candidates) {
        if (Test-Path $candidate) { return $candidate }
    }
    throw "python was not found"
}

$python = Find-Python
$roundtrip_exe = Join-Path $build "k8_roundtrip.exe"
$hardened_exe = Join-Path $build "Obfusk8_hardened.exe"
$roundtrip_obj = Join-Path $build "k8_roundtrip.obj"
$main_obj = Join-Path $build "main.obj"
$hello_exe = Join-Path $build "hello_world.exe"
$hello_obj = Join-Path $build "hello_world.obj"

Push-Location $build
try {
    Write-Host "building $roundtrip_exe"
    Invoke-Cl "/nologo /std:c++17 /EHsc /utf-8 /I `"$transform`" `"$roundtrip`" /Fe:`"$roundtrip_exe`" /Fo:`"$roundtrip_obj`""

    Write-Host "building $hardened_exe"
    Invoke-Cl "/nologo /std:c++17 /EHsc /utf-8 `"$main`" /Fe:`"$hardened_exe`" /Fo:`"$main_obj`""

    Write-Host "building $hello_exe"
    Invoke-Cl "/nologo /std:c++17 /EHsc /utf-8 `"$hello`" /Fe:`"$hello_exe`" /Fo:`"$hello_obj`""
} finally {
    Pop-Location
}

Write-Host "running block and literal self-tests"
& $roundtrip_exe
if ($LASTEXITCODE -ne 0) { throw "k8_roundtrip failed" }

Write-Host "checking hello world output and exit code"
$output = & $hello_exe
if ($LASTEXITCODE -ne 0) { throw "hello_world exited with code $LASTEXITCODE" }
if ($output -isnot [string] -or $output -cne "hello world from Obfusk8") {
    throw "unexpected hello_world output: $output"
}

Write-Host "running static hardening verifier"
& $python (Join-Path $PSScriptRoot "verify_hardening.py") --target $hardened_exe
if ($LASTEXITCODE -ne 0) { throw "verify_hardening failed" }

Write-Host "all Obfusk8 self-tests passed"
