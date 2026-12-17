$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $projectRoot

$python = Join-Path $projectRoot 'venv\Scripts\python.exe'
if (-not (Test-Path $python)) {
    throw 'Create the project virtual environment first; venv\Scripts\python.exe was not found.'
}

$mkcertCommand = Get-Command mkcert -ErrorAction SilentlyContinue
if ($mkcertCommand) {
    $mkcert = $mkcertCommand.Source
} else {
    $mkcertPackagePath = Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages'
    $mkcertFile = Get-ChildItem -Path $mkcertPackagePath -Filter 'mkcert.exe' -Recurse `
        -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $mkcertFile) {
        throw 'mkcert was not found. Install it with: winget install --id FiloSottile.mkcert'
    }
    $mkcert = $mkcertFile.FullName
}

$wifiAddress = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object {
    $_.InterfaceAlias -match 'Wi-?Fi|Wireless' -and
    $_.AddressState -eq 'Preferred' -and
    $_.IPAddress -notmatch '^(127\.|169\.254\.)'
} | Select-Object -First 1
if (-not $wifiAddress) {
    throw 'Connect this computer to Wi-Fi, then run this script again.'
}
$lanIp = $wifiAddress.IPAddress
if (-not $lanIp) {
    throw "Could not find this computer's Wi-Fi IPv4 address."
}

$certificateDirectory = Join-Path $env:LOCALAPPDATA 'ElimuPass\local-phone-test'
$safeIp = $lanIp -replace '\.', '-'
$certificateFile = Join-Path $certificateDirectory "phone-$safeIp.pem"
$keyFile = Join-Path $certificateDirectory "phone-$safeIp-key.pem"
$shareDirectory = Join-Path $certificateDirectory "phone-ca-$safeIp"
$caFile = Join-Path $shareDirectory 'ElimuPass-Local-CA.cer'
New-Item -ItemType Directory -Path $certificateDirectory -Force | Out-Null
New-Item -ItemType Directory -Path $shareDirectory -Force | Out-Null

& $mkcert -install
if ($LASTEXITCODE -ne 0) {
    throw 'Could not install the local development CA in this Windows user account.'
}
if (-not (Test-Path $certificateFile) -or -not (Test-Path $keyFile)) {
    & $mkcert -cert-file $certificateFile -key-file $keyFile $lanIp
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not create an HTTPS certificate for this Wi-Fi address.'
    }
}

$caDirectory = (& $mkcert -CAROOT).Trim()
$caPem = Join-Path $caDirectory 'rootCA.pem'
if (-not (Test-Path $caPem)) {
    throw 'mkcert did not create its public root certificate.'
}
if (Test-Path $caFile) {
    Remove-Item -LiteralPath $caFile -Force
}
& certutil.exe -decode $caPem $caFile | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw 'Could not prepare the public certificate for phone installation.'
}

if (-not $env:DATABASE_URL) {
    $securePassword = Read-Host 'Enter the PostgreSQL app_user password' -AsSecureString
    $passwordPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
    try {
        $password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($passwordPointer)
        $encodedPassword = [Uri]::EscapeDataString($password)
        $env:DATABASE_URL = "postgresql://app_user:$encodedPassword@localhost:5432/schoolapp"
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordPointer)
        $securePassword.Dispose()
        $password = $null
        $encodedPassword = $null
    }
}
if (-not $env:JWT_SECRET) {
    $env:JWT_SECRET = (& $python -c "import secrets; print(secrets.token_urlsafe(48))").Trim()
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not generate a temporary JWT secret.'
    }
}
$env:RP_ID = $lanIp
$env:ORIGIN = "https://${lanIp}:8000"

$caServer = $null
try {
    $serverArguments = "-m http.server 8765 --bind 0.0.0.0 --directory `"$shareDirectory`""
    $caServer = Start-Process -FilePath $python -ArgumentList $serverArguments `
        -PassThru -WindowStyle Hidden
    Start-Sleep -Milliseconds 500
    if ($caServer.HasExited) {
        throw 'Could not start the temporary phone-certificate download server on port 8765.'
    }

    Write-Host ''
    Write-Host "Phone certificate: http://${lanIp}:8765/ElimuPass-Local-CA.cer"
    Write-Host "ElimuPass phone URL: https://${lanIp}:8000"
    Write-Host 'Use a private Wi-Fi network. Stop the servers with Ctrl+C when finished.'
    Write-Host ''

    & $python -m uvicorn main:app --host 0.0.0.0 --port 8000 `
        --ssl-certfile $certificateFile --ssl-keyfile $keyFile
} finally {
    if ($caServer -and (Get-Process -Id $caServer.Id -ErrorAction SilentlyContinue)) {
        Stop-Process -Id $caServer.Id
    }
}
