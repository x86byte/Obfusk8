param([string]$Path)

if (-not (Test-Path $Path)) { Write-Error "File not found: $Path"; exit 1 }

$bytes = [System.IO.File]::ReadAllBytes($Path)
if ($bytes.Length -lt 0x40) { Write-Error "Invalid PE file: too small"; exit 1 }
[int64]$peSigOffset = [System.BitConverter]::ToUInt32($bytes, 0x3C)
if ($peSigOffset -lt 0x40 -or ($peSigOffset + 24) -gt $bytes.Length) { Write-Error "Invalid PE header offset"; exit 1 }

for ($i = 0x80; $i -lt $peSigOffset - 4; $i++) {
    if ($bytes[$i] -eq 0x52 -and $bytes[$i+1] -eq 0x69 -and $bytes[$i+2] -eq 0x63 -and $bytes[$i+3] -eq 0x68) {
        for ($j = $i; $j -lt $peSigOffset; $j++) { $bytes[$j] = 0 }
        Write-Host "[OK] Rich header stripped at offset 0x$($i.ToString('X'))"
        break
    }
}

$fileHeaderOff = $peSigOffset + 4
$timeDateStampOff = $fileHeaderOff + 4
$fakeTs = [System.BitConverter]::GetBytes(0x62E5C6D0)
$fakeTs.CopyTo($bytes, $timeDateStampOff)

$optHdrOff = $fileHeaderOff + 20
if (($optHdrOff + 2) -le $bytes.Length) {
    $optHdrMagic = [System.BitConverter]::ToUInt16($bytes, $optHdrOff)
    $numDataDirOff = $null
    $dataDirFirst = $null
    if ($optHdrMagic -eq 0x20B -and ($optHdrOff + 112) -le $bytes.Length) {
        $numDataDirOff = $optHdrOff + 108
        $dataDirFirst = $optHdrOff + 112
    } elseif ($optHdrMagic -eq 0x10B -and ($optHdrOff + 96) -le $bytes.Length) {
        $numDataDirOff = $optHdrOff + 92
        $dataDirFirst = $optHdrOff + 96
    }
    if ($null -ne $numDataDirOff) {
        $numDataDir = [System.BitConverter]::ToUInt32($bytes, $numDataDirOff)
        $debugOff = $dataDirFirst + 6 * 8
        if ($numDataDir -gt 6 -and ($debugOff + 8) -le $bytes.Length) {
            for ($j = 0; $j -lt 8; $j++) { $bytes[$debugOff + $j] = 0 }
            Write-Host "[OK] Debug directory cleared"
        }
    }
}

[System.IO.File]::WriteAllBytes($Path, $bytes)
Write-Host "[OK] PE obfuscation complete: $Path"
