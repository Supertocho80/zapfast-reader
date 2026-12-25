param(
    [string]$Version = ""
)

& {
    param(
        [string]$RequestedVersion,
        [string]$ScriptDir
    )

    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    [Net.ServicePointManager]::SecurityProtocol = (
        [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    )

    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        throw "LOCALAPPDATA is not set; cannot determine install directory."
    }

    $destDir = Join-Path $env:LOCALAPPDATA "Programs\zapfast-reader"
    $repo = "Supertocho80/zapfast-reader-rs"
    $tempDir = $null

    try {
        $sourceDir = $null

        if (
            [string]::IsNullOrWhiteSpace($RequestedVersion) -and
            -not [string]::IsNullOrWhiteSpace($ScriptDir) -and
            (Test-Path -LiteralPath (Join-Path $ScriptDir "zapfast-reader.exe")) -and
            (Test-Path -LiteralPath (Join-Path $ScriptDir "zapfast-mcp.exe"))
        ) {
            $sourceDir = $ScriptDir
            Write-Host "Installing zapfast-reader from local folder: $sourceDir"
        } else {
            $headers = @{ 'User-Agent' = 'zapfast-reader-installer' }
            if ([string]::IsNullOrWhiteSpace($RequestedVersion)) {
                Write-Host "Fetching latest release metadata from GitHub..."
                $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -Headers $headers -UseBasicParsing
                $tag = [string]$release.tag_name
                if ([string]::IsNullOrWhiteSpace($tag)) {
                    throw "Could not determine latest release tag from GitHub."
                }
                $ver = $tag.Trim().TrimStart('v')
            } else {
                $ver = $RequestedVersion.Trim().TrimStart('v')
                $tag = "v$ver"
            }

            if ($ver -notmatch '^[0-9A-Za-z._-]+$') {
                throw "Invalid version string: '$ver'"
            }

            $archiveBase = "zapfast-reader-$ver-x86_64-windows"
            $archiveName = "$archiveBase.zip"
            $baseUrl = "https://github.com/$repo/releases/download/$tag"

            $tempDir = Join-Path ([IO.Path]::GetTempPath()) ("zapfast-reader-install-" + [Guid]::NewGuid().ToString("N"))
            New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

            $zipPath = Join-Path $tempDir $archiveName
            $sumsPath = Join-Path $tempDir "SHA256SUMS"
            $extractDir = Join-Path $tempDir "extract"

            Write-Host "Downloading $archiveName ($tag)..."
            Invoke-WebRequest -Uri "$baseUrl/$archiveName" -OutFile $zipPath -Headers $headers -UseBasicParsing
            Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS" -OutFile $sumsPath -Headers $headers -UseBasicParsing

            $expectedHash = $null
            foreach ($line in (Get-Content -LiteralPath $sumsPath)) {
                if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
                    if ($Matches[2] -eq $archiveName) {
                        $expectedHash = $Matches[1].ToLowerInvariant()
                        break
                    }
                }
            }
            if ([string]::IsNullOrWhiteSpace($expectedHash)) {
                throw "Could not find checksum for $archiveName in SHA256SUMS. Aborting."
            }

            $actualHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualHash -ne $expectedHash) {
                throw "SHA256 mismatch for $archiveName (expected $expectedHash, got $actualHash). Aborting."
            }
            Write-Host "SHA256 verified."

            Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force

            $nestedDir = Join-Path $extractDir $archiveBase
            if (
                (Test-Path -LiteralPath (Join-Path $nestedDir "zapfast-reader.exe")) -and
                (Test-Path -LiteralPath (Join-Path $nestedDir "zapfast-mcp.exe"))
            ) {
                $sourceDir = $nestedDir
            } elseif (
                (Test-Path -LiteralPath (Join-Path $extractDir "zapfast-reader.exe")) -and
                (Test-Path -LiteralPath (Join-Path $extractDir "zapfast-mcp.exe"))
            ) {
                $sourceDir = $extractDir
            } else {
                throw "Downloaded archive does not contain zapfast-reader.exe and zapfast-mcp.exe."
            }
        }

        New-Item -ItemType Directory -Path $destDir -Force | Out-Null

        foreach ($exe in @("zapfast-reader.exe", "zapfast-mcp.exe")) {
            $src = Join-Path $sourceDir $exe
            $dst = Join-Path $destDir $exe
            try {
                Copy-Item -LiteralPath $src -Destination $dst -Force
            } catch {
                throw "Could not install $exe to $dst (the file may be in use). Close any running zapfast-reader, zapfast-mcp, or MCP client (such as Claude Desktop or Claude Code) and try again. Details: $($_.Exception.Message)"
            }
        }

        foreach ($doc in @("README.md", "LICENSE", "THIRD-PARTY-LICENSES.txt")) {
            $docSrc = Join-Path $sourceDir $doc
            if (Test-Path -LiteralPath $docSrc) {
                Copy-Item -LiteralPath $docSrc -Destination (Join-Path $destDir $doc) -Force
            }
        }

        $normDest = $destDir.TrimEnd('\')

        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $userEntries = @()
        if (-not [string]::IsNullOrEmpty($userPath)) {
            $userEntries = $userPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
        }
        $inUserPath = $false
        foreach ($entry in $userEntries) {
            if ($entry.Trim().TrimEnd('\') -ieq $normDest) {
                $inUserPath = $true
                break
            }
        }
        if (-not $inUserPath) {
            $newUserPath = if ([string]::IsNullOrWhiteSpace($userPath)) {
                $destDir
            } else {
                $userPath.TrimEnd(';') + ";" + $destDir
            }
            [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
            Write-Host "Added $destDir to your user PATH."
        }

        $procEntries = @()
        if (-not [string]::IsNullOrEmpty($env:Path)) {
            $procEntries = $env:Path -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
        }
        $inProcPath = $false
        foreach ($entry in $procEntries) {
            if ($entry.Trim().TrimEnd('\') -ieq $normDest) {
                $inProcPath = $true
                break
            }
        }
        if (-not $inProcPath) {
            $env:Path = if ([string]::IsNullOrWhiteSpace($env:Path)) {
                $destDir
            } else {
                $env:Path.TrimEnd(';') + ";" + $destDir
            }
        }

        $readerExe = Join-Path $destDir "zapfast-reader.exe"
        $mcpExe = Join-Path $destDir "zapfast-mcp.exe"

        Write-Host "Installed to $destDir"

        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $readerExe
        $psi.Arguments = "--chats --limit 1"
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
        $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

        $proc = [System.Diagnostics.Process]::Start($psi)
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrText = $proc.StandardError.ReadToEnd()
        $proc.WaitForExit()
        $null = $stdoutTask.Result
        $exitCode = $proc.ExitCode

        if ($exitCode -eq 0) {
            Write-Host "Verification passed: zapfast-reader can read your ZapFast archive."
            Write-Host "Next step: run 'zapfast-reader --chats --limit 5' (open a new terminal if PATH did not refresh)."
        } else {
            Write-Host "Installed, but verification check returned exit code ${exitCode}:"
            if (-not [string]::IsNullOrWhiteSpace($stderrText)) {
                Write-Host $stderrText.Trim()
            }
            Write-Host "Next step: open ZapFast, link WhatsApp if needed, then run 'zapfast-reader --chats --limit 5'."
        }

        Write-Host ""
        Write-Host "To register the MCP server in Claude Code, run:"
        Write-Host "  claude mcp add --scope user zapfast -- `"$mcpExe`""
    } finally {
        if (-not [string]::IsNullOrWhiteSpace($tempDir) -and (Test-Path -LiteralPath $tempDir)) {
            Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
} $Version $PSScriptRoot
