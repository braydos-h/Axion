param(
    [ValidateSet("preflight","deploy","run","collect","replay","compare","verify-cleanup","cleanup","all")]
    [string]$Action = "all",
    [ValidateSet("smoke","full")]
    [string]$Suite = "smoke",
    [string]$RunId = "",
    [string]$Hosts = "vps,oracle",
    [string]$Axion = "",
    [string]$BaselineRunId = "",
    [int]$P0Target = 20,
    [int]$BenignTarget = 200,
    [int]$RunTimeout = 900,
    [switch]$Resume
)
# Developer-only two-VPS isolated lab runner. Never installed by install.sh.
# Example: pwsh -File .\lab\run.ps1 -Suite smoke
#          pwsh -File .\lab\run.ps1 -Suite full -Action run -Resume
$ErrorActionPreference = "Stop"
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Py = $null
foreach ($candidate in @("python", "python3", "py")) {
    $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
    if ($cmd) { $Py = $cmd.Source; break }
}
if (-not $Py) {
    if (Get-Command wsl.exe -ErrorAction SilentlyContinue) {
        # Fallback: run the orchestrator inside WSL using Windows ssh config is not available;
        # require python on Windows/PowerShell host.
    }
    throw "python interpreter not found on PATH (required for lab/run.py)"
}
$ArgsList = @("$Here\run.py", "--action", $Action, "--suite", $Suite, "--hosts", $Hosts,
              "--p0-target", "$P0Target", "--benign-target", "$BenignTarget", "--run-timeout", "$RunTimeout")
if ($RunId -ne "") { $ArgsList += @("--run-id", $RunId) }
if ($Axion -ne "") { $ArgsList += @("--axion", $Axion) }
if ($BaselineRunId -ne "") { $ArgsList += @("--baseline-run-id", $BaselineRunId) }
if ($Resume) { $ArgsList += "--resume" }
& $Py @ArgsList
exit $LASTEXITCODE
