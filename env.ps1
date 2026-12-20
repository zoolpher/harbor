$Root = $PSScriptRoot
$Deps = Join-Path $Root ".deps"

$env:CARGO_HOME = Join-Path $Deps "cargo"
$env:GOCACHE    = Join-Path $Deps "go\cache"
$env:GOMODCACHE = Join-Path $Deps "go\mod"
$env:GOTMPDIR   = Join-Path $Deps "tmp"
$env:TEMP       = Join-Path $Deps "tmp"
$env:TMP        = Join-Path $Deps "tmp"

Write-Host "Harbor env active -> $Deps"