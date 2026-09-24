[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$BinaryPath,

    [Parameter(Mandatory = $true)]
    [string]$EvidenceDirectory,

    [string]$AdapterName = "QuicFuscate-CI-E2E",
    [string]$ClientTunAddress = "10.252.0.2",
    [string]$ServerTunAddress = "10.252.0.1",
    [string]$ClientTunAddress6 = "fd00::2",
    [string]$ServerTunAddress6 = "fd00::1"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Endpoint = $env:QUICFUSCATE_WINDOWS_E2E_ENDPOINT
$QKey = $env:QUICFUSCATE_WINDOWS_E2E_QKEY
$CaPem = $env:QUICFUSCATE_WINDOWS_E2E_CA_PEM
$ClientProcess = $null
$CleanupRequired = $false
$TemporaryRoot = Join-Path ([System.IO.Path]::GetTempPath()) `
    "quicfuscate-wintun-tunnel-$([guid]::NewGuid())"
$CaPath = Join-Path $TemporaryRoot "ca.crt"
$StandardOutputPath = Join-Path $TemporaryRoot "client.stdout.log"
$StandardErrorPath = Join-Path $TemporaryRoot "client.stderr.log"
$RunStartedAtUtc = [DateTime]::UtcNow
$Phase = "preflight"
$EvidenceStatus = "running"
$FailureMessage = $null
$ClientStartedAtUtc = $null
$TlsReadyAtUtc = $null
$ConnectedPolicyReadyAtUtc = $null
$AdapterQueryStartedAtUtc = $null
$AdapterReadyAtUtc = $null
$AdapterSnapshot = $null
$PingAttempts = @()
$PingAttempts6 = @()
$ClientAliveBeforeCleanup = $false

function Require-SecretValue {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [AllowEmptyString()]
        [string]$Value
    )

    if ([string]::IsNullOrWhiteSpace($Value)) {
        throw "Required secret environment variable $Name is missing"
    }
}

function Read-SharedText {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $Stream = [System.IO.FileStream]::new(
        $Path,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::ReadWrite
    )
    try {
        $Reader = [System.IO.StreamReader]::new($Stream)
        try {
            return $Reader.ReadToEnd()
        }
        finally {
            $Reader.Dispose()
        }
    }
    finally {
        $Stream.Dispose()
    }
}

function Write-RedactedClientLogs {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Paths,

        [Parameter(Mandatory = $true)]
        [string]$DestinationDirectory,

        [Parameter(Mandatory = $true)]
        [string[]]$SensitiveValues
    )

    foreach ($Path in $Paths) {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            continue
        }
        $Content = Read-SharedText -Path $Path
        foreach ($SensitiveValue in $SensitiveValues) {
            if (-not [string]::IsNullOrWhiteSpace($SensitiveValue)) {
                $Content = $Content.Replace($SensitiveValue, "<redacted>")
            }
        }
        foreach ($SensitiveValue in $SensitiveValues) {
            if ((-not [string]::IsNullOrWhiteSpace($SensitiveValue)) -and
                $Content.Contains($SensitiveValue)) {
                throw "Redacted client evidence still contains a sensitive value"
            }
        }
        $Destination = Join-Path $DestinationDirectory `
            ([System.IO.Path]::GetFileName($Path))
        [System.IO.File]::WriteAllText($Destination, $Content)
    }
}

function Wait-ForLogPattern {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Paths,

        [Parameter(Mandatory = $true)]
        [string]$Pattern,

        [Parameter(Mandatory = $true)]
        [System.Diagnostics.Process]$Process,

        [int]$TimeoutSeconds = 60
    )

    $Deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while ([DateTime]::UtcNow -lt $Deadline) {
        $Process.Refresh()
        if ($Process.HasExited) {
            throw "QuicFuscate client exited before log pattern '$Pattern'"
        }
        foreach ($Path in $Paths) {
            if ((Test-Path -LiteralPath $Path -PathType Leaf) -and
                (Read-SharedText -Path $Path).Contains($Pattern)) {
                return
            }
        }
        Start-Sleep -Milliseconds 100
    }
    throw "Timed out waiting for QuicFuscate client log pattern '$Pattern'"
}

function Invoke-ExactFirewallCleanup {
    if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
        return
    }
    & $BinaryPath client --remote $Endpoint --cleanup-firewall
    if ($LASTEXITCODE -ne 0) {
        throw "QuicFuscate stale firewall cleanup exited with $LASTEXITCODE"
    }
}

function Wait-ForAdapterAbsence {
    $Deadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
        $Adapters = @(Get-NetAdapter -Name $AdapterName -IncludeHidden `
            -ErrorAction SilentlyContinue)
        if ($Adapters.Count -eq 0) {
            return
        }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $Deadline)

    throw "Wintun adapter '$AdapterName' remained after client process exit"
}

function Wait-ForTunnelAdapterReady {
    $Deadline = [DateTime]::UtcNow.AddSeconds(15)
    $LastDiagnostic = "adapter not observed"
    do {
        $Adapters = @(Get-NetAdapter -Name $AdapterName -IncludeHidden `
            -ErrorAction SilentlyContinue)
        if ($Adapters.Count -eq 1) {
            $Adapter = $Adapters[0]
            $Ipv4Addresses = @(Get-NetIPAddress -InterfaceIndex $Adapter.ifIndex `
                -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Where-Object IPAddress -eq $ClientTunAddress)
            $Ipv6Addresses = @(Get-NetIPAddress -InterfaceIndex $Adapter.ifIndex `
                -AddressFamily IPv6 -ErrorAction SilentlyContinue |
                Where-Object IPAddress -eq $ClientTunAddress6)
            $Ipv4Interfaces = @(Get-NetIPInterface -InterfaceIndex $Adapter.ifIndex `
                -AddressFamily IPv4 -ErrorAction SilentlyContinue)
            $Ipv6Interfaces = @(Get-NetIPInterface -InterfaceIndex $Adapter.ifIndex `
                -AddressFamily IPv6 -ErrorAction SilentlyContinue)
            $LastDiagnostic = "status=$($Adapter.Status) ipv4=$($Ipv4Addresses.Count) " +
                "ipv6=$($Ipv6Addresses.Count) mtu4=$($Ipv4Interfaces.NlMtu -join ',') " +
                "mtu6=$($Ipv6Interfaces.NlMtu -join ',')"
            if (($Adapter.Status -eq "Up") -and
                ($Ipv4Addresses.Count -eq 1) -and
                ($Ipv6Addresses.Count -eq 1) -and
                ($Ipv4Interfaces.Count -eq 1) -and
                ($Ipv6Interfaces.Count -eq 1)) {
                return [ordered]@{
                    if_index = $Adapter.ifIndex
                    status = [string]$Adapter.Status
                    mtu_ipv4 = $Ipv4Interfaces[0].NlMtu
                    mtu_ipv6 = $Ipv6Interfaces[0].NlMtu
                }
            }
        }
        else {
            $LastDiagnostic = "adapter_count=$($Adapters.Count)"
        }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $Deadline)

    throw "Wintun adapter '$AdapterName' did not become dual-stack ready: $LastDiagnostic"
}

function Read-TunDatapathSnapshot {
    # NDIS datapath forensics for the tunnel-echo window. wintun.sys drops
    # outbound frames inside TunSendNetBufferLists when the miniport
    # datapath is paused (NDIS_STATUS_PAUSED) or the session is
    # unregistered (NDIS_STATUS_MEDIA_DISCONNECTED); every such drop lands
    # in ifOutDiscards on the adapter statistics, so a +5 delta across the
    # ping window proves the frames died inside the driver gate rather
    # than upstream in tcpip or WFP. Pure diagnostics - never gates.
    $Snapshot = [ordered]@{ utc = [DateTime]::UtcNow.ToString("o") }
    $Adapters = @(Get-NetAdapter -Name $AdapterName -IncludeHidden `
        -ErrorAction SilentlyContinue)
    if ($Adapters.Count -gt 0) {
        $Adapter = $Adapters[0]
        # Property availability varies by Windows build: read each field
        # through psobject so a missing member can never throw the run.
        foreach ($Field in @(
            @{ Key = "status"; Name = "Status" },
            @{ Key = "media_connect"; Name = "MediaConnectState" },
            @{ Key = "admin_status"; Name = "AdminStatus" },
            @{ Key = "connector_present"; Name = "ConnectorPresent" },
            @{ Key = "media_duplex"; Name = "MediaDuplexState" },
            @{ Key = "if_oper_status"; Name = "InterfaceOperationalStatus" })) {
            $Member = $Adapter.psobject.Properties[$Field.Name]
            if ($null -ne $Member) {
                $Snapshot[$Field.Key] = [string]$Member.Value
            }
        }
        try {
            $Stats = Get-NetAdapterStatistics -Name $AdapterName `
                -IncludeHidden -ErrorAction Stop
            # Property names vary across NetAdapter builds: copy every
            # numeric member so the delta stays observable regardless of
            # the underlying counter naming scheme.
            foreach ($Member in $Stats.psobject.Properties) {
                if ($Member.Value -is [int] -or $Member.Value -is [long] `
                    -or $Member.Value -is [uint64] -or $Member.Value -is [uint32]) {
                    $Snapshot["stats_$($Member.Name)"] = $Member.Value
                }
            }
        }
        catch {
            $Snapshot["stats_error"] = $_.Exception.Message
        }
    }
    else {
        $Snapshot["adapter"] = "absent"
    }
    try {
        $Perf = Get-CimInstance Win32_PerfRawData_Tcpip_NetworkInterface `
            -ErrorAction Stop |
            Where-Object { $_.Name -like "*$AdapterName*" -or $_.Name -like "*wintun*" }
        if ($Perf) {
            foreach ($Prop in @(
                @{ Key = "perf_out_discarded"; Name = "PacketsOutboundDiscarded" },
                @{ Key = "perf_out_errors"; Name = "PacketsOutboundErrors" },
                @{ Key = "perf_out_unicast"; Name = "PacketsSentUnicastPersec" })) {
                $Member = $Perf.psobject.Properties[$Prop.Name]
                if ($null -ne $Member) {
                    $Snapshot[$Prop.Key] = $Member.Value
                }
            }
        }
    }
    catch {
        $Snapshot["perf_error"] = $_.Exception.Message
    }
    return $Snapshot
}

function Write-NdisDatapathDiagnostics {
    # Dumps the datapath snapshots taken around the ping window, the
    # adapter binding table (a pending protocol/filter bind holds the
    # miniport datapath paused), and every NDIS ETW event captured during
    # the window (MiniportPause/MiniportRestart transitions name the
    # component that suspended the wintun datapath).
    param(
        [Parameter(Mandatory = $true)]$Before,
        [Parameter(Mandatory = $true)]$After,
        [Parameter(Mandatory = $true)][string]$NdisEtlPath,
        [Parameter(Mandatory = $true)][string]$DestinationDirectory
    )
    $DiagPath = Join-Path $DestinationDirectory "ndis-datapath.txt"
    $Out = [System.Text.StringBuilder]::new()
    [void]$Out.AppendLine("=== datapath snapshot before pings ===")
    [void]$Out.AppendLine(($Before | ConvertTo-Json -Depth 4))
    [void]$Out.AppendLine("=== datapath snapshot after pings ===")
    [void]$Out.AppendLine(($After | ConvertTo-Json -Depth 4))
    [void]$Out.AppendLine("=== bindings on $AdapterName ===")
    try {
        [void]$Out.AppendLine((Get-NetAdapterBinding -Name $AdapterName `
            -IncludeHidden -AllBindings -ErrorAction Stop | Out-String))
    }
    catch {
        [void]$Out.AppendLine("binding dump failed: $($_.Exception.Message)")
    }
    [void]$Out.AppendLine("=== NDIS ETW events in window ===")
    try {
        $Events = @(Get-WinEvent -Path $NdisEtlPath -Oldest -ErrorAction Stop)
        [void]$Out.AppendLine("total_events=$($Events.Count)")
        foreach ($Event in $Events) {
            $Line = "{0} id={1} level={2} task={3} msg={4}" -f `
                $Event.TimeCreated.ToString("o"), $Event.Id, `
                $Event.LevelDisplayName, $Event.TaskDisplayName, `
                ($Event.Message -replace "\s+", " ").Trim()
            [void]$Out.AppendLine($Line)
        }
    }
    catch {
        [void]$Out.AppendLine("etl read failed: $($_.Exception.Message)")
    }
    [System.IO.File]::WriteAllText($DiagPath, $Out.ToString())
}

function Write-WfpDiagnostics {
    # Captures the live WFP state while the connected policy is still
    # installed: the state XML carries every managed filter plus recent net
    # events (classify drops record the responsible filter ID), and the
    # route/address dump proves where the ping was actually sent. Pure
    # diagnostics - must never change the gate outcome.
    param(
        [Parameter(Mandatory = $true)]
        [string]$DestinationDirectory
    )
    try {
        $StatePath = Join-Path $DestinationDirectory "wfp-state.xml"
        & netsh wfp show state "file=$StatePath" | Out-Null
    }
    catch {
        Write-Output "WFP state capture failed: $($_.Exception.Message)"
    }
    try {
        # Classify-drop net events are a separate dump from the filter state:
        # each record names the responsible filterId, layer, addresses and
        # protocol - it is the direct verdict on whether WFP ate the echo.
        $EventsPath = Join-Path $DestinationDirectory "wfp-netevents.xml"
        & netsh wfp show netevents "file=$EventsPath" | Out-Null
    }
    catch {
        Write-Output "WFP netevents capture failed: $($_.Exception.Message)"
    }
    try {
        $DiagPath = Join-Path $DestinationDirectory "tunnel-route-diagnostics.txt"
        $Out = [System.Text.StringBuilder]::new()
        [void]$Out.AppendLine("=== adapter ($AdapterName) ===")
        $Adapters = @(Get-NetAdapter -Name $AdapterName -IncludeHidden `
            -ErrorAction SilentlyContinue)
        [void]$Out.AppendLine(($Adapters | Format-List `
            Name, ifIndex, NetLuid, Status, LinkSpeed, MtuSize | Out-String))
        foreach ($Adapter in $Adapters) {
            [void]$Out.AppendLine("=== addresses on ifIndex $($Adapter.ifIndex) ===")
            [void]$Out.AppendLine((Get-NetIPAddress -InterfaceIndex $Adapter.ifIndex `
                -ErrorAction SilentlyContinue | Format-List `
                IPAddress, PrefixLength, AddressFamily, AddressState, SkipAsSource |
                Out-String))
            [void]$Out.AppendLine("=== routes on ifIndex $($Adapter.ifIndex) ===")
            [void]$Out.AppendLine((Get-NetRoute -InterfaceIndex $Adapter.ifIndex `
                -ErrorAction SilentlyContinue | Format-Table `
                DestinationPrefix, NextHop, RouteMetric, ifMetric, Protocol -AutoSize |
                Out-String))
        }
        [void]$Out.AppendLine("=== route lookup $ServerTunAddress ===")
        [void]$Out.AppendLine((Find-NetRoute -RemoteIPAddress $ServerTunAddress `
            -ErrorAction SilentlyContinue | Format-Table `
            DestinationPrefix, NextHop, InterfaceAlias, InterfaceIndex, IPAddress -AutoSize |
            Out-String))
        [void]$Out.AppendLine("=== route lookup $ServerTunAddress6 ===")
        [void]$Out.AppendLine((Find-NetRoute -RemoteIPAddress $ServerTunAddress6 `
            -ErrorAction SilentlyContinue | Format-Table `
            DestinationPrefix, NextHop, InterfaceAlias, InterfaceIndex, IPAddress -AutoSize |
            Out-String))
        [System.IO.File]::WriteAllText($DiagPath, $Out.ToString())
    }
    catch {
        Write-Output "tunnel route diagnostics failed: $($_.Exception.Message)"
    }
}

function Invoke-TunnelPingAttempt {
    param(
        [Parameter(Mandatory = $true)]
        [string]$TargetAddress,

        [Parameter(Mandatory = $true)]
        [ValidateSet("IPv4", "IPv6")]
        [string]$AddressFamily,

        [Parameter(Mandatory = $true)]
        [int]$Attempt
    )

    $StartedAtUtc = [DateTime]::UtcNow
    $Succeeded = $false
    $ErrorMessage = $null
    $PingStatus = $null
    try {
        # Non-quiet Test-Connection returns a status record per echo request;
        # Status distinguishes a local-stack drop ("General failure",
        # DestinationUnreachable) from a sent-but-unanswered echo ("TimedOut") -
        # the -Quiet boolean cannot tell a WFP drop from a dead data path.
        $FamilyArg = if ($AddressFamily -eq "IPv4") { @{ IPv4 = $true } } `
            else { @{ IPv6 = $true } }
        $Result = Test-Connection -TargetName $TargetAddress @FamilyArg `
            -Count 1 -TimeoutSeconds 3 -ErrorAction Stop
        $Succeeded = [bool]($Result | Where-Object { $_.Status -eq "Success" })
        $PingStatus = ($Result | ForEach-Object {
            if ($_.PSObject.Properties["Status"]) { [string]$_.Status }
            elseif ($_.PSObject.Properties["StatusCode"]) { [string]$_.StatusCode }
            else { "unknown" }
        }) -join ","
    }
    catch {
        $ErrorMessage = $_.Exception.Message
    }
    $CompletedAtUtc = [DateTime]::UtcNow

    return [ordered]@{
        attempt = $Attempt
        address_family = $AddressFamily
        started_at_utc = $StartedAtUtc.ToString("o")
        completed_at_utc = $CompletedAtUtc.ToString("o")
        duration_ms = [Math]::Round(
            ($CompletedAtUtc - $StartedAtUtc).TotalMilliseconds,
            3
        )
        success = $Succeeded
        ping_status = $PingStatus
        error = $ErrorMessage
    }
}

Require-SecretValue -Name "QUICFUSCATE_WINDOWS_E2E_ENDPOINT" -Value $Endpoint
Require-SecretValue -Name "QUICFUSCATE_WINDOWS_E2E_QKEY" -Value $QKey
Require-SecretValue -Name "QUICFUSCATE_WINDOWS_E2E_CA_PEM" -Value $CaPem

if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
    throw "QuicFuscate binary does not exist: $BinaryPath"
}
$WintunPath = Join-Path (Split-Path -Parent $BinaryPath) "wintun.dll"
if (-not (Test-Path -LiteralPath $WintunPath -PathType Leaf)) {
    throw "Verified Wintun DLL is not beside the QuicFuscate binary: $WintunPath"
}

$Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$Principal = [Security.Principal.WindowsPrincipal]::new($Identity)
if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "The native Wintun test-host proof requires an elevated Windows runner"
}

$EndpointHost = $Endpoint
if ($EndpointHost.StartsWith("[")) {
    $ClosingBracket = $EndpointHost.IndexOf("]")
    if ($ClosingBracket -lt 2) {
        throw "Invalid bracketed endpoint: $Endpoint"
    }
    $EndpointHost = $EndpointHost.Substring(1, $ClosingBracket - 1)
}
elseif ($EndpointHost.Contains(":")) {
    $EndpointHost = $EndpointHost.Substring(0, $EndpointHost.LastIndexOf(":"))
}
if ([string]::IsNullOrWhiteSpace($EndpointHost)) {
    throw "Invalid endpoint host: $Endpoint"
}

New-Item -ItemType Directory -Path $TemporaryRoot | Out-Null
New-Item -ItemType Directory -Path $EvidenceDirectory -Force | Out-Null
[System.IO.File]::WriteAllText($CaPath, $CaPem)
[Environment]::SetEnvironmentVariable("QUICFUSCATE_WINDOWS_E2E_ENDPOINT", $null, "Process")
[Environment]::SetEnvironmentVariable("QUICFUSCATE_WINDOWS_E2E_QKEY", $null, "Process")
[Environment]::SetEnvironmentVariable("QUICFUSCATE_WINDOWS_E2E_CA_PEM", $null, "Process")
$CaPem = $null

try {
    $Phase = "stale-firewall-cleanup"
    Invoke-ExactFirewallCleanup

    $Arguments = @(
        "client",
        "--remote", $Endpoint,
        "--url", "https://$EndpointHost/",
        "--qkey", $QKey,
        "--ca-file", $CaPath,
        "--verify-peer",
        "--no-utls",
        "--disable-doh",
        "--tun",
        "--tun-name", $AdapterName,
        "--kill-switch",
        "--heartbeat-timeout-ms", "15000",
        "-v"
    )
    [Environment]::SetEnvironmentVariable(
        "QUICFUSCATE_CLIENT_RECV_DIAGNOSTICS",
        "1",
        "Process"
    )
    $ClientProcess = Start-Process -FilePath $BinaryPath `
        -ArgumentList $Arguments `
        -NoNewWindow `
        -PassThru `
        -RedirectStandardOutput $StandardOutputPath `
        -RedirectStandardError $StandardErrorPath
    [Environment]::SetEnvironmentVariable(
        "QUICFUSCATE_CLIENT_RECV_DIAGNOSTICS",
        $null,
        "Process"
    )
    $ClientStartedAtUtc = [DateTime]::UtcNow
    $Arguments[6] = "<cleared>"
    $CleanupRequired = $true

    $Phase = "tls-readiness"
    Wait-ForLogPattern -Paths @($StandardOutputPath, $StandardErrorPath) `
        -Pattern "TLS handshake complete" `
        -Process $ClientProcess
    $TlsReadyAtUtc = [DateTime]::UtcNow
    $Phase = "connected-firewall-readiness"
    Wait-ForLogPattern -Paths @($StandardOutputPath, $StandardErrorPath) `
        -Pattern "Kill switch: VPN traffic allowed, non-VPN blocked" `
        -Process $ClientProcess
    $ConnectedPolicyReadyAtUtc = [DateTime]::UtcNow

    $Phase = "adapter-readiness"
    $AdapterQueryStartedAtUtc = [DateTime]::UtcNow
    $AdapterSnapshot = Wait-ForTunnelAdapterReady
    $AdapterReadyAtUtc = [DateTime]::UtcNow

    $Phase = "ipv4-tunnel-ping"
    $PingSuccesses = 0
    # pktmon packet-path capture around the echo window: each recorded frame
    # names every NDIS component it traversed plus the component that dropped
    # it. This is the definitive boundary probe for "did the echo reach the
    # Wintun miniport" when the reader ring reports nothing.
    $PktmonEtl = Join-Path $EvidenceDirectory "pktmon.etl"
    $PktmonTxt = Join-Path $EvidenceDirectory "pktmon.txt"
    $PktmonActive = $false
    try {
        & pktmon filter remove 2>$null | Out-Null
        & pktmon filter add -i $ServerTunAddress 2>$null | Out-Null
        & pktmon filter add -i $ServerTunAddress6 2>$null | Out-Null
        & pktmon start --capture --file-name $PktmonEtl --pkt-size 0 `
            2>$null | Out-Null
        $PktmonActive = $true
    }
    catch {
        Write-Output "pktmon start failed: $($_.Exception.Message)"
    }
    # NDIS datapath forensics around the same window: the adapter statistics
    # delta proves whether wintun.sys discarded the echoes at its send gate
    # (ifOutDiscards += 5), and the NDIS ETW trace records the
    # pause/restart transitions that explain who suspended the datapath.
    $NdisEtl = Join-Path $EvidenceDirectory "ndis.etl"
    $NdisTraceActive = $false
    $DatapathBefore = $null
    try {
        $DatapathBefore = Read-TunDatapathSnapshot
    }
    catch {
        Write-Output "datapath snapshot failed: $($_.Exception.Message)"
    }
    try {
        & logman create trace qfndis -ets -o $NdisEtl `
            -p "Microsoft-Windows-NDIS" 0xffffffffffffffff 0x05 `
            2>$null | Out-Null
        $NdisTraceActive = $true
    }
    catch {
        Write-Output "NDIS trace start failed: $($_.Exception.Message)"
    }
    for ($Attempt = 1; $Attempt -le 5; $Attempt++) {
        $PingResult = Invoke-TunnelPingAttempt `
            -TargetAddress $ServerTunAddress `
            -AddressFamily "IPv4" `
            -Attempt $Attempt
        $PingAttempts += $PingResult
        if ($PingResult.success) {
            $PingSuccesses++
        }
    }
    $DatapathAfter = $null
    try {
        $DatapathAfter = Read-TunDatapathSnapshot
    }
    catch {
        Write-Output "datapath snapshot failed: $($_.Exception.Message)"
    }
    if ($NdisTraceActive) {
        try {
            & logman stop qfndis -ets 2>$null | Out-Null
        }
        catch {
            Write-Output "NDIS trace stop failed: $($_.Exception.Message)"
        }
    }
    try {
        Write-NdisDatapathDiagnostics -Before $DatapathBefore `
            -After $DatapathAfter -NdisEtlPath $NdisEtl `
            -DestinationDirectory $EvidenceDirectory
    }
    catch {
        Write-Output "NDIS datapath diagnostics failed: $($_.Exception.Message)"
    }
    if ($PktmonActive) {
        try {
            & pktmon stop 2>$null | Out-Null
            & pktmon format $PktmonEtl -o $PktmonTxt 2>$null | Out-Null
        }
        catch {
            Write-Output "pktmon stop/format failed: $($_.Exception.Message)"
        }
    }
    if ($PingSuccesses -ne 5) {
        throw "Authenticated Wintun IPv4 tunnel ping passed $PingSuccesses/5 attempts"
    }

    $Phase = "ipv6-tunnel-ping"
    $PingSuccesses6 = 0
    for ($Attempt = 1; $Attempt -le 5; $Attempt++) {
        $PingResult = Invoke-TunnelPingAttempt `
            -TargetAddress $ServerTunAddress6 `
            -AddressFamily "IPv6" `
            -Attempt $Attempt
        $PingAttempts6 += $PingResult
        if ($PingResult.success) {
            $PingSuccesses6++
        }
    }
    if ($PingSuccesses6 -ne 5) {
        throw "Authenticated Wintun IPv6 tunnel ping passed $PingSuccesses6/5 attempts"
    }

    $ClientProcess.Refresh()
    if ($ClientProcess.HasExited) {
        throw "QuicFuscate client exited after authenticated tunnel ping"
    }

    $CombinedLog = ""
    foreach ($LogPath in @($StandardOutputPath, $StandardErrorPath)) {
        if (Test-Path -LiteralPath $LogPath -PathType Leaf) {
            $CombinedLog += Read-SharedText -Path $LogPath
        }
    }
    if ($CombinedLog.Contains($QKey)) {
        throw "QuicFuscate client log exposed the raw QKey"
    }

    $Phase = "cleanup"
    Stop-Process -InputObject $ClientProcess -Force -ErrorAction SilentlyContinue
    if (-not $ClientProcess.WaitForExit(15000)) {
        throw "QuicFuscate client did not exit within 15 seconds"
    }
    $ClientProcess = $null

    Invoke-ExactFirewallCleanup
    $CleanupRequired = $false
    Wait-ForAdapterAbsence

    $Os = Get-CimInstance Win32_OperatingSystem
    $EndpointHash = [Convert]::ToHexString(
        [Security.Cryptography.SHA256]::HashData(
            [Text.Encoding]::UTF8.GetBytes($Endpoint)
        )
    ).ToLowerInvariant()
    $BinarySha256 =
        (Get-FileHash -LiteralPath $BinaryPath -Algorithm SHA256).Hash.ToLowerInvariant()
    [ordered]@{
        schema = "quicfuscate.wintun-tunnel-e2e.v1"
        git_sha = $env:GITHUB_SHA
        windows_caption = $Os.Caption
        windows_version = $Os.Version
        windows_build = $Os.BuildNumber
        binary_sha256 = $BinarySha256
        endpoint_sha256 = $EndpointHash
        adapter_name = $AdapterName
        adapter_if_index = $AdapterSnapshot.if_index
        adapter_status = $AdapterSnapshot.status
        adapter_mtu_ipv4 = $AdapterSnapshot.mtu_ipv4
        adapter_mtu_ipv6 = $AdapterSnapshot.mtu_ipv6
        client_tun_address = $ClientTunAddress
        server_tun_address = $ServerTunAddress
        client_tun_address_ipv6 = $ClientTunAddress6
        server_tun_address_ipv6 = $ServerTunAddress6
        tls_authenticated = $true
        connected_wfp_policy = $true
        tunnel_ping_attempts = 5
        tunnel_ping_successes = $PingSuccesses
        tunnel_ping_ipv6_attempts = 5
        tunnel_ping_ipv6_successes = $PingSuccesses6
        client_process_exit = "forced"
        stale_cleanup = $true
        adapter_residue = 0
        qkey_log_residue = 0
    } | ConvertTo-Json | Set-Content `
        -LiteralPath (Join-Path $EvidenceDirectory "windows-tunnel-e2e.json") `
        -Encoding utf8

    $EvidenceStatus = "passed"
    $Phase = "complete"
    Write-Output "Native Windows-to-Linux tunnel proof passed: authenticated=true ipv4=5/5 ipv6=5/5 cleanup=true"
}
catch {
    $EvidenceStatus = "failed"
    $FailureMessage = $_.Exception.Message
    throw
}
finally {
    try {
        if ($null -ne $ClientProcess) {
            $ClientProcess.Refresh()
            $ClientAliveBeforeCleanup = -not $ClientProcess.HasExited
        }
        [ordered]@{
            schema = "quicfuscate.wintun-tunnel-e2e-progress.v1"
            git_sha = $env:GITHUB_SHA
            status = $EvidenceStatus
            phase = $Phase
            failure = $FailureMessage
            run_started_at_utc = $RunStartedAtUtc.ToString("o")
            client_started_at_utc = if ($null -eq $ClientStartedAtUtc) {
                $null
            } else {
                $ClientStartedAtUtc.ToString("o")
            }
            tls_ready_at_utc = if ($null -eq $TlsReadyAtUtc) {
                $null
            } else {
                $TlsReadyAtUtc.ToString("o")
            }
            connected_policy_ready_at_utc = if ($null -eq $ConnectedPolicyReadyAtUtc) {
                $null
            } else {
                $ConnectedPolicyReadyAtUtc.ToString("o")
            }
            adapter_query_started_at_utc = if ($null -eq $AdapterQueryStartedAtUtc) {
                $null
            } else {
                $AdapterQueryStartedAtUtc.ToString("o")
            }
            adapter_ready_at_utc = if ($null -eq $AdapterReadyAtUtc) {
                $null
            } else {
                $AdapterReadyAtUtc.ToString("o")
            }
            adapter = $AdapterSnapshot
            ipv4_attempts = $PingAttempts
            ipv6_attempts = $PingAttempts6
            client_alive_before_cleanup = $ClientAliveBeforeCleanup
        } | ConvertTo-Json -Depth 6 | Set-Content `
            -LiteralPath (Join-Path $EvidenceDirectory `
                "windows-tunnel-e2e-progress.json") `
            -Encoding utf8
        Write-WfpDiagnostics -DestinationDirectory $EvidenceDirectory
        if ($null -ne $ClientProcess) {
            if (-not $ClientProcess.HasExited) {
                Stop-Process -Id $ClientProcess.Id -Force -ErrorAction SilentlyContinue
                Wait-Process -Id $ClientProcess.Id -Timeout 15 -ErrorAction SilentlyContinue
            }
        }
        Write-RedactedClientLogs `
            -Paths @($StandardOutputPath, $StandardErrorPath) `
            -DestinationDirectory $EvidenceDirectory `
            -SensitiveValues @($QKey, $Endpoint)
    }
    finally {
        if ($CleanupRequired) {
            Invoke-ExactFirewallCleanup
        }
        Wait-ForAdapterAbsence
        if (Test-Path -LiteralPath $TemporaryRoot) {
            Remove-Item -LiteralPath $TemporaryRoot -Recurse -Force
        }
        [Environment]::SetEnvironmentVariable(
            "QUICFUSCATE_CLIENT_RECV_DIAGNOSTICS",
            $null,
            "Process"
        )
        $QKey = $null
    }
}
