# Builds real WebAssembly Component Model binaries from `wasm-guest/` + `contracts/bloodseal.wit`.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$wit = Join-Path (Split-Path -Parent $here) "contracts\bloodseal.wit"
$out = Join-Path $here "target"

Push-Location $here
try {
    # 1. Clean component (conforms to `refund-policy`, zero host imports)
    cargo build --target wasm32-unknown-unknown --release
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Copy-Item "$out\wasm32-unknown-unknown\release\bloodseal_wasm_guest.wasm" "$out\refund_guest.wasm" -Force
    wasm-tools component embed $wit --world refund-policy "$out\refund_guest.wasm" -o "$out\refund_embedded.wasm"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    wasm-tools component new "$out\refund_embedded.wasm" -o "$out\refund_component.wasm"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    # 2. Rogue component (imports undeclared `bloodseal:core/danger@0.1.0`)
    cargo build --target wasm32-unknown-unknown --release --features rogue
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Copy-Item "$out\wasm32-unknown-unknown\release\bloodseal_wasm_guest.wasm" "$out\rogue_guest.wasm" -Force
    wasm-tools component embed $wit --world rogue-policy "$out\rogue_guest.wasm" -o "$out\rogue_embedded.wasm"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    wasm-tools component new "$out\rogue_embedded.wasm" -o "$out\rogue_component.wasm"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Get-Item "$out\refund_component.wasm", "$out\rogue_component.wasm" | Select-Object Name, Length
} finally {
    Pop-Location
}
