<#
.SYNOPSIS
Runs the tests of each package from a test binary at a fixed path.

.DESCRIPTION
Windows Firewall keys its prompts and rules on the program path. go test builds
each test binary into a new temporary folder, so every run asks again and leaves
a rule behind. A binary at a fixed path asks once.

The binaries go under %LOCALAPPDATA%, outside the synced tree.
#>
param(
    [string]$Pattern = './...'
)

$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:LOCALAPPDATA 'splitwire-tests'
New-Item -ItemType Directory -Force -Path $dir | Out-Null

$packages = go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}' $Pattern | Where-Object { $_ }
foreach ($pkg in $packages) {
    $exe = Join-Path $dir (($pkg -replace '[\\/]', '_') + '.test.exe')
    go test -c -o $exe $pkg
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Push-Location (go list -f '{{.Dir}}' $pkg)
    try {
        & $exe
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } finally {
        Pop-Location
    }
}
