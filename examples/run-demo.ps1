#requires -Version 5.1
# All runs use NEW temporary copies and a public, synthetic passphrase.
[CmdletBinding()]
param([string]$Cosveil = $env:COSVEIL_BIN)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $Cosveil) {
    $local = Join-Path $repoRoot 'target/release/cosveil.exe'
    if (Test-Path -LiteralPath $local -PathType Leaf) { $Cosveil = $local }
    else { $Cosveil = 'cosveil' }
}
$app = Get-Command $Cosveil -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $app) { throw 'Build with cargo build --locked --release or pass -Cosveil PATH to an extracted executable.' }
$bin = $app.Source
$utf8 = New-Object System.Text.UTF8Encoding($false)

function Invoke-Veil {
    & $bin @args
    if ($LASTEXITCODE -ne 0) { throw "cosveil $($args[0]) exited $LASTEXITCODE" }
}

function Invoke-Example($name, $target, $resource, $extension) {
    $dir = Join-Path $work $name
    $null = New-Item -ItemType Directory -Path $dir
    $repo = Join-Path $dir 'original'
    $shadow = Join-Path $dir 'shadow'
    $handoff = Join-Path $dir 'handoff'
    $html = Join-Path $dir 'audit.html'
    # Copy only fixture inputs, never a developer's local .env, vault, Git history or build output.
    foreach ($entry in Get-Content -LiteralPath (Join-Path $PSScriptRoot 'demo-inputs.txt')) {
        if ($entry.StartsWith("$name/", [StringComparison]::Ordinal)) {
            $dest = Join-Path $repo $entry.Substring($name.Length + 1)
            [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest))
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot $entry) -Destination $dest
        }
    }
    & git -C $repo init --quiet --template=
    if ($LASTEXITCODE -ne 0) { throw 'git init failed; install Git and put it on PATH.' }

    Write-Host "[$name] 1/4  Initialize the copy, seal the vault and export the editable slice."
    $null = Invoke-Veil init $repo
    Invoke-Veil vault lock --repo $repo
    Invoke-Veil export $repo --out $shadow --level l3 --only $target --only $resource --deps skeleton
    $state = Invoke-Veil status $repo --json | ConvertFrom-Json
    if ($state.shadows[0].skeleton_files -lt 1) { throw 'Expected at least one read-only dependency.' }

    Write-Host "[$name] 2/4  Publish a Git-free handoff; inspect those exact files."
    Invoke-Veil handoff --repo $repo --from $shadow --out $handoff
    if ((Test-Path -LiteralPath "$handoff/.git") -or (Test-Path -LiteralPath "$handoff/.cosveil")) {
        throw 'Private metadata reached the handoff.'
    }
    $report = Invoke-Veil audit $handoff --vault "$repo/.cosveil/vault.json" --config "$repo/.cosveil/config.toml" --html $html --json | ConvertFrom-Json
    if (-not $report.passed -or !(Test-Path -LiteralPath $html -PathType Leaf)) { throw 'Missing clean audit.' }

    Write-Host "[$name] 3/4  Translate a question and a simulated reply, entirely offline."
    $alias = Invoke-Veil prompt --repo $repo --mask --text 'MooringPolicy'
    if (-not $alias -or $alias -ceq 'MooringPolicy') { throw 'Type was not masked.' }
    $question = Invoke-Veil prompt --repo $repo --mask --text 'Raise the capacity in MooringPolicy.'
    $reply = Invoke-Veil prompt --repo $repo --unmask --text "I changed $alias."
    if (!$question.Contains($alias) -or $reply -cne 'I changed MooringPolicy.') { throw 'Chat did not round-trip.' }
    Write-Host "  outbound: $question"
    Write-Host "  inbound:  $reply"

    Write-Host "[$name] 4/4  Return one line from the handoff, preview, then apply."
    $hits = @(Get-ChildItem -LiteralPath $handoff -Recurse -File -Filter "*.$extension" | Where-Object {
        [IO.File]::ReadAllText($_.FullName).Contains('return 24')
    })
    if ($hits.Count -ne 1) { throw 'Expected exactly one editable capacity rule.' }
    $edit = $hits[0].FullName
    $mapped = [IO.File]::ReadAllText($edit)
    if (!$mapped.Contains($alias)) { throw 'Chat and exported type names disagree.' }
    $original = Join-Path $repo $target
    $before = [IO.File]::ReadAllText($original)
    $relative = $edit.Substring($handoff.Length + 1).Replace('\', '/')
    $lines = [IO.File]::ReadAllLines($edit)
    $line = 0
    while (!$lines[$line].Contains('return 24')) { $line++ }
    $n = $line + 1
    $patch = Join-Path $dir 'reply.diff'
    $hunk = @("--- a/$relative", "+++ b/$relative", "@@ -$n +$n @@", "-$($lines[$line])", "+$($lines[$line].Replace('return 24', 'return 36'))")
    [IO.File]::WriteAllText($patch, (($hunk -join "`n") + "`n"), $utf8)
    Invoke-Veil ingest --repo $repo --from $shadow --patch $patch --dry-run
    if ([IO.File]::ReadAllText((Join-Path $shadow $relative)) -cne $mapped) { throw 'Preview modified the shadow.' }
    if ([IO.File]::ReadAllText($original) -cne $before) { throw 'Preview modified the original.' }
    Invoke-Veil ingest --repo $repo --from $shadow --patch $patch --apply
    if ([IO.File]::ReadAllText($original) -cne $before.Replace('return 24', 'return 36')) { throw 'Incorrect restored source.' }
    $vault = Invoke-Veil vault status --repo $repo --json | ConvertFrom-Json
    if (!$vault.locked) { throw 'The private vault was not left encrypted.' }
    Write-Host "  audit: $html"
}

$work = Join-Path ([IO.Path]::GetTempPath()) ('cosveil-demo-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $work
Write-Host "100% synthetic. Only disposable copies below $work will be edited."
$old = [Environment]::GetEnvironmentVariable('COSVEIL_PASSPHRASE', 'Process')
try {
    $env:COSVEIL_PASSPHRASE = 'synthetic-public-demo-only'
    Invoke-Example 'demo-java-spring' 'src/main/java/demo/harbor/MooringPolicy.java' 'src/main/resources' 'java'
    Invoke-Example 'demo-go-service' 'mooring/policy.go' 'settings.properties' 'go'
    Invoke-Example 'demo-python-fastapi' 'mooring/policy.py' 'contracts/night.proto' 'py'
} finally {
    [Environment]::SetEnvironmentVariable('COSVEIL_PASSPHRASE', $old, 'Process')
}
Write-Host "Three round trips passed. Inspect the audit.html files under $work; delete that temporary directory when finished."
