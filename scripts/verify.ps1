# Compatibility entry point. All checks live in cmd/verify.
$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
try {
    go run -mod=vendor -trimpath ./cmd/verify
    if ($LASTEXITCODE -ne 0) { throw "Verification failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
}
