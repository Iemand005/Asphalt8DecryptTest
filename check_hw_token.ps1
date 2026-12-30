[Windows.System.Profile.HardwareIdentification, Windows.System.Profile, ContentType=WindowsRuntime] | Out-Null
[Windows.Security.Cryptography.Core.HashAlgorithmProvider, Windows.Security.Cryptography.Core, ContentType=WindowsRuntime] | Out-Null
[Windows.Security.Cryptography.Core.HashAlgorithmNames, Windows.Security.Cryptography.Core, ContentType=WindowsRuntime] | Out-Null
[Windows.Security.Cryptography.CryptographicBuffer, Windows.Security.Cryptography, ContentType=WindowsRuntime] | Out-Null
[Windows.Storage.Streams.DataReader, Windows.Storage.Streams, ContentType=WindowsRuntime] | Out-Null

function To-Bytes($buf) {
    $r = [Windows.Storage.Streams.DataReader]::FromBuffer($buf)
    $b = New-Object byte[] ($buf.Length)
    $r.ReadBytes($b)
    return $b
}

function Show-Candidates($label, $bytes) {
    $hex = ($bytes | ForEach-Object { $_.ToString('x2') }) -join ''
    $utf8 = [Text.Encoding]::UTF8.GetBytes($hex)
    $uni = [Text.Encoding]::Unicode.GetBytes($hex)
    $inputs = @{
        'raw' = $bytes
        'hex_utf8' = $utf8
        'hex_utf16' = $uni
    }
    foreach ($algName in @('SHA256', 'SHA1', 'MD5', 'SHA384', 'SHA512')) {
        $alg = [Windows.Security.Cryptography.Core.HashAlgorithmProvider]::OpenAlgorithm($algName)
        foreach ($iname in $inputs.Keys) {
            $inBytes = $inputs[$iname]
            $inBuf = [Windows.Security.Cryptography.CryptographicBuffer]::CreateFromByteArray($inBytes)
            $hbuf = $alg.HashData($inBuf)
            $hb = To-Bytes $hbuf
            if ($hb.Length -ge 16) {
                $u0 = [BitConverter]::ToUInt32($hb, 0)
                $u1 = [BitConverter]::ToUInt32($hb, 4)
                $u2 = [BitConverter]::ToUInt32($hb, 8)
                $u3 = [BitConverter]::ToUInt32($hb, 12)
                $s = "$u0 $u1 $u2 $u3"
                Write-Output ("{0} | {1} | {2} -> {3}" -f $label, $algName, $iname, $s)
            }
        }
    }
}

try {
    $h1 = [Windows.System.Profile.HardwareIdentification]::GetSystemIdForPublisher()
    $b1 = To-Bytes $h1
    Write-Output ("GetSystemIdForPublisher len=" + $b1.Length)
    Show-Candidates 'GetSystemIdForPublisher' $b1
} catch { Write-Output ("GetSystemIdForPublisher err: " + $_.Exception.Message) }

try {
    $h2 = [Windows.System.Profile.HardwareIdentification]::GetPackageSpecificToken($null)
    if ($null -ne $h2) {
        $b2 = To-Bytes $h2
        Write-Output ("GetPackageSpecificToken(null) len=" + $b2.Length)
        Show-Candidates 'GetPackageSpecificToken' $b2
    }
} catch { Write-Output ("GetPackageSpecificToken err: " + $_.Exception.Message) }

Write-Output "Target tokens:"
Write-Output "  1647732324 1667576631 1664640313 825505893"
Write-Output "  845427558 875652148 828728372 1630746674"
