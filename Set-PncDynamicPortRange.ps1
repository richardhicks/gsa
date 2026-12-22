<#PSScriptInfo

.VERSION 1.1

.GUID 90129629-3ed2-49ac-8864-743601f1d2e9

.AUTHOR Richard Hicks

.COMPANYNAME Richard M. Hicks Consulting, Inc.

.COPYRIGHT Copyright (C) 2026 Richard M. Hicks Consulting, Inc. All Rights Reserved.

.LICENSE Licensed under the MIT License. See LICENSE file in the project root for full license information.

.LICENSEURI https://github.com/richardhicks/gsa/blob/main/LICENSE

.PROJECTURI https://github.com/richardhicks/gsa/blob/main/Set-PncDynamicPortRange.ps1

.TAGS Entra, PrivateNetworkConnector, PrivateAccess, GlobalSecureAccess, DynamicPortRange, AutoReusePortRange, ZTNA, ZeroTrust, TCP, UDP, IPv4, IPv6

.RELEASENOTES
    1.1 - Configures a TCP auto-reuse port range (10000-47000) and restores the default TCP dynamic port range (49152-65535). The auto-reuse range ends at 47000 to prevent a conflict with Windows Remote Management (WinRM) on TCP port 47001. Servers configured with version 1.0 should be updated by running this version. UDP settings are unchanged. Adds a pre-flight check for auto-reuse support, checks for excluded TCP port ranges that overlap the auto-reuse range, stops if listening ports or excluded port ranges cannot be queried, writes a transcript log, and returns exit code 1 on failure.
    1.0 - Initial release.

#>

<#

.SYNOPSIS
    Configures TCP and UDP port ranges to prevent port exhaustion on servers running the Microsoft Entra Private Network Connector.

.DESCRIPTION
    Servers running the Microsoft Entra Private Network Connector service (WAPCSvc) may exhaust the default Windows
    dynamic port range under heavy load, resulting in failed connections. This script makes the following changes.

    TCP - Sets the dynamic port range to the Windows default (49152-65535) over IPv4 and IPv6 and configures an auto-reuse
    port range (10000-47000). Auto-reuse allows a single local port to be used for simultaneous connections to different
    destinations. The two ranges must not overlap. Microsoft's documented auto-reuse range (10000-49151) includes TCP port
    47001, which prevents Windows Remote Management (WinRM) from listening on that port, so this script ends the range at 47000.

    UDP - Expands the dynamic port range to 10000-65534 over IPv4 and IPv6. Auto-reuse does not apply to UDP.

    Before making changes, the script validates that the Entra Private Network Connector service is present and running,
    that this version of Windows supports a TCP auto-reuse port range, and that no services are listening on TCP ports and no
    excluded TCP port ranges overlap the auto-reuse range, because services cannot listen on those ports after the change.
    No changes are made if any check fails or if listening ports or excluded port ranges cannot be queried. A server restart is required for the changes to take effect.

    A transcript is written to $env:ProgramData\RMHCI\PowerShell. The script returns exit code 1 if it fails.

.PARAMETER Force
    Applies the changes even if services are listening on TCP ports or excluded TCP port ranges overlap the auto-reuse range. Review the listening ports and excluded port ranges before using this parameter.

.INPUTS
    None. This script does not accept pipeline input.

.OUTPUTS
    System.String. A message is returned when the settings are updated successfully.

.EXAMPLE
    .\Set-PncDynamicPortRange.ps1

    Configures the TCP and UDP port ranges if the Entra Private Network Connector service is running and no services are listening on TCP ports in the auto-reuse range.

.EXAMPLE
    .\Set-PncDynamicPortRange.ps1 -WhatIf

    Performs all checks and shows the changes that would be made without making them.

.EXAMPLE
    .\Set-PncDynamicPortRange.ps1 -Force

    Configures the TCP and UDP port ranges even if services are listening on TCP ports in the auto-reuse range. This may be required on servers configured with version 1.0 of this script, where Windows services can be assigned listening ports from the expanded dynamic port range.

.LINK
    https://directaccess.richardhicks.com/2025/11/11/preventing-port-exhaustion-on-entra-private-network-connector-servers/

.LINK
    https://learn.microsoft.com/en-us/entra/global-secure-access/concept-connectors#configure-dynamic-and-autoreuse-tcp-port-ranges

.NOTES
    Version:        1.1
    Creation Date:  July 27, 2026
    Last Updated:   December 22, 2026
    Author:         Richard Hicks
    Organization:   Richard M. Hicks Consulting, Inc.
    Contact:        rich@richardhicks.com
    Website:        https://www.richardhicks.com/

#>

#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding(SupportsShouldProcess)]

Param (

    [Switch]$Force

)

#Region Settings

# TCP auto-reuse port range (10000-47000). Must not overlap the TCP dynamic port range. The range ends at 47000 because
# Windows Remote Management (WinRM) listens on TCP port 47001 by default and cannot bind to it if it is in this range.
$AutoReuseStart = 10000
$AutoReuseCount = 37001
$AutoReuseEnd = $AutoReuseStart + $AutoReuseCount - 1
$TcpSettingNames = 'Internet', 'Datacenter', 'Compat'

#EndRegion

#Region Logging

$ScriptName = [System.IO.Path]::GetFileNameWithoutExtension($PSCommandPath)
$LogPath = Join-Path $env:ProgramData 'RMHCI\PowerShell'
$LogFile = Join-Path $LogPath ('{0}-{1}.log' -f $ScriptName, (Get-Date -Format 'yyyyMMdd-HHmmss'))

If (-not (Test-Path -Path $LogPath)) {

    New-Item -Path $LogPath -ItemType Directory -Force -WhatIf:$false -Confirm:$false | Out-Null

}

Start-Transcript -Path $LogFile -WhatIf:$false -Confirm:$false | Out-Null
$ExitCode = 0

#EndRegion

Try {

    #Region Pre-flight checks

    # Validate the Entra Private Network Connector service (WAPCSvc) is present and running
    $Service = Get-Service -Name 'WAPCSvc' -ErrorAction SilentlyContinue

    If ($Null -eq $Service) {

        Throw 'The Microsoft Entra Private Network Connector service (WAPCSvc) is not installed on this server. No changes have been made.'

    }

    If ($Service.Status -ne 'Running') {

        Throw "The Microsoft Entra Private Network Connector service (WAPCSvc) is not running (current status: $($Service.Status)). No changes have been made."

    }

    # Validate this version of Windows supports a TCP auto-reuse port range before changing anything, so a server is never
    # left with the default TCP dynamic port range and no auto-reuse range
    $SetTcpSettingCommand = Get-Command -Name 'Set-NetTCPSetting' -ErrorAction SilentlyContinue

    If ($Null -eq $SetTcpSettingCommand -or -not $SetTcpSettingCommand.Parameters.ContainsKey('AutoReusePortRangeStartPort') -or -not $SetTcpSettingCommand.Parameters.ContainsKey('AutoReusePortRangeNumberOfPorts')) {

        Throw 'This version of Windows does not support a TCP auto-reuse port range (Set-NetTCPSetting has no AutoReusePortRange parameters). No changes have been made.'

    }

    $ExistingSettingNames = @(Get-NetTCPSetting -ErrorAction Stop).SettingName
    $MissingSettingNames = @($TcpSettingNames | Where-Object { $_ -notin $ExistingSettingNames })

    If ($MissingSettingNames.Count -gt 0) {

        Throw "The following TCP settings were not found on this server: $($MissingSettingNames -join ', '). No changes have been made."

    }

    # Listening ports and excluded port ranges in the auto-reuse port range are reported together before stopping
    $Conflict = $False

    # Check for services listening on TCP ports in the auto-reuse port range. Stop if listening ports cannot be queried.
    Try {

        $ListeningPorts = @(Get-NetTCPConnection -State Listen -ErrorAction Stop)

    }

    Catch {

        # Get-NetTCPConnection returns ObjectNotFound when nothing is listening
        If ($_.CategoryInfo.Category -ne 'ObjectNotFound') {

            Throw "Unable to query listening TCP ports. $($_.Exception.Message) No changes have been made."

        }

        $ListeningPorts = @()

    }

    $Listeners = @($ListeningPorts | Where-Object { $_.LocalPort -ge $AutoReuseStart -and $_.LocalPort -le $AutoReuseEnd } | Sort-Object -Property LocalPort, OwningProcess -Unique)

    If ($Listeners.Count -gt 0) {

        ForEach ($Listener in $Listeners) {

            $ProcessName = (Get-Process -Id $Listener.OwningProcess -ErrorAction SilentlyContinue).ProcessName
            Write-Warning "TCP port $($Listener.LocalPort) is in use by $ProcessName (PID $($Listener.OwningProcess))."

        }

        $Conflict = $True

    }

    # Check for excluded TCP port ranges that overlap the auto-reuse port range. Stop if they cannot be queried.
    $ExcludedRanges = ForEach ($IpVersion in 'ipv4', 'ipv6') {

        $NetshOutput = netsh.exe interface $IpVersion show excludedportrange protocol=tcp

        If ($LASTEXITCODE -ne 0) {

            Throw "Unable to query excluded TCP port ranges over $($IpVersion.ToUpper()). Netsh.exe returned exit code $LASTEXITCODE. No changes have been made."

        }

        # Range lines are '<start> <end>', followed by '*' for administered (persistent) exclusions
        ForEach ($Line in $NetshOutput) {

            If ($Line -match '^\s*(\d+)\s+(\d+)\s*(\*)?\s*$') {

                [PSCustomObject]@{

                    IpVersion    = $IpVersion.ToUpper()
                    StartPort    = [int]$Matches[1]
                    EndPort      = [int]$Matches[2]
                    Administered = $Null -ne $Matches[3]

                }

            }

        }

    }

    $OverlappingRanges = @($ExcludedRanges | Where-Object { $_.StartPort -le $AutoReuseEnd -and $_.EndPort -ge $AutoReuseStart })

    If ($OverlappingRanges.Count -gt 0) {

        ForEach ($Range in $OverlappingRanges) {

            If ($Range.Administered) {

                Write-Warning "Excluded TCP port range $($Range.StartPort)-$($Range.EndPort) over $($Range.IpVersion) overlaps the auto-reuse range. This is an administered exclusion and remains after a restart."

            }

            Else {

                Write-Warning "Excluded TCP port range $($Range.StartPort)-$($Range.EndPort) over $($Range.IpVersion) overlaps the auto-reuse range."

            }

        }

        $Conflict = $True

    }

    If ($Conflict -and -not $Force) {

        Throw "Listening ports or excluded port ranges were found in the TCP auto-reuse range ($AutoReuseStart-$AutoReuseEnd). If the TCP dynamic port range was expanded previously, these may be Windows services or system port reservations (for example, Hyper-V or WinNAT) that move to the default range after a restart. Review the warnings above, then use -Force to continue. No changes have been made."

    }

    #EndRegion

    If (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Set TCP dynamic port range to 49152-65535, TCP auto-reuse port range to $AutoReuseStart-$AutoReuseEnd, and UDP dynamic port range to 10000-65534")) {

        Return

    }

    #Region Apply settings

    # Set dynamic port ranges for TCP and UDP protocols
    $PortSettings = @(

        @{IpVersion = 'ipv4'; Protocol = 'tcp'; StartPort = 49152; NumberOfPorts = 16384}
        @{IpVersion = 'ipv6'; Protocol = 'tcp'; StartPort = 49152; NumberOfPorts = 16384}
        @{IpVersion = 'ipv4'; Protocol = 'udp'; StartPort = 10000; NumberOfPorts = 55535}
        @{IpVersion = 'ipv6'; Protocol = 'udp'; StartPort = 10000; NumberOfPorts = 55535}

    )

    $Failed = $False
    $TcpFailed = $False

    ForEach ($Setting in $PortSettings) {

        Write-Verbose "Setting dynamic port range for $($Setting.Protocol.ToUpper()) over $($Setting.IpVersion.ToUpper())..."
        netsh.exe interface $Setting.IpVersion set dynamicportrange protocol=$($Setting.Protocol) startport=$($Setting.StartPort) numberofports=$($Setting.NumberOfPorts) | Out-Null

        If ($LASTEXITCODE -ne 0) {

            Write-Warning "Failed to set dynamic port range for $($Setting.Protocol.ToUpper()) over $($Setting.IpVersion.ToUpper()). Netsh.exe returned exit code $LASTEXITCODE."
            $Failed = $True

            If ($Setting.Protocol -eq 'tcp') {

                $TcpFailed = $True

            }

        }

    }

    # Configure the TCP auto-reuse port range only if the TCP dynamic port range was set, to prevent overlapping ranges
    If ($TcpFailed) {

        Write-Warning 'The TCP auto-reuse port range was not configured because the TCP dynamic port range could not be set.'

    }

    Else {

        Write-Verbose "Setting auto-reuse port range for TCP to $AutoReuseStart-$AutoReuseEnd..."

        $AutoReuseSettings = @{

            SettingName                     = $TcpSettingNames
            AutoReusePortRangeStartPort     = $AutoReuseStart
            AutoReusePortRangeNumberOfPorts = $AutoReuseCount
            Confirm                         = $False
            ErrorAction                     = 'Stop'

        }

        Try {

            Set-NetTCPSetting @AutoReuseSettings

        }

        Catch {

            Write-Warning "Failed to set the TCP auto-reuse port range. $($_.Exception.Message)"
            $Failed = $True

        }

    }

    If ($Failed) {

        Throw 'One or more port range settings could not be applied. Review the warnings above and try again.'

    }

    Write-Output 'Port range settings updated successfully.'
    Write-Warning 'The server must be restarted for these changes to take effect.'

    #EndRegion

}

Catch {

    # Record the error in the transcript before logging stops
    $ErrorActionPreference = 'Continue'
    Write-Error -ErrorRecord $_
    $ExitCode = 1

}

Finally {

    # Stop-Transcript honors -WhatIf and -Confirm in PowerShell 7, which would leave the transcript running. Windows
    # PowerShell 5.1 does not have these parameters, so the preferences are overridden here instead.
    $WhatIfPreference = $False
    $ConfirmPreference = 'None'
    Stop-Transcript | Out-Null

}

If ($ExitCode -ne 0) {

    Exit $ExitCode

}
# SIG # Begin signature block
# MIIk7QYJKoZIhvcNAQcCoIIk3jCCJNoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAW48yyhuVuMTD/
# 44ym67APyx8QFYB+j7B6jkQ2UUWoNKCCH6YwggWNMIIEdaADAgECAhAOmxiO+dAt
# 5+/bUOIIQBhaMA0GCSqGSIb3DQEBDAUAMGUxCzAJBgNVBAYTAlVTMRUwEwYDVQQK
# EwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xJDAiBgNV
# BAMTG0RpZ2lDZXJ0IEFzc3VyZWQgSUQgUm9vdCBDQTAeFw0yMjA4MDEwMDAwMDBa
# Fw0zMTExMDkyMzU5NTlaMGIxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2Vy
# dCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xITAfBgNVBAMTGERpZ2lD
# ZXJ0IFRydXN0ZWQgUm9vdCBHNDCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoC
# ggIBAL/mkHNo3rvkXUo8MCIwaTPswqclLskhPfKK2FnC4SmnPVirdprNrnsbhA3E
# MB/zG6Q4FutWxpdtHauyefLKEdLkX9YFPFIPUh/GnhWlfr6fqVcWWVVyr2iTcMKy
# unWZanMylNEQRBAu34LzB4TmdDttceItDBvuINXJIB1jKS3O7F5OyJP4IWGbNOsF
# xl7sWxq868nPzaw0QF+xembud8hIqGZXV59UWI4MK7dPpzDZVu7Ke13jrclPXuU1
# 5zHL2pNe3I6PgNq2kZhAkHnDeMe2scS1ahg4AxCN2NQ3pC4FfYj1gj4QkXCrVYJB
# MtfbBHMqbpEBfCFM1LyuGwN1XXhm2ToxRJozQL8I11pJpMLmqaBn3aQnvKFPObUR
# WBf3JFxGj2T3wWmIdph2PVldQnaHiZdpekjw4KISG2aadMreSx7nDmOu5tTvkpI6
# nj3cAORFJYm2mkQZK37AlLTSYW3rM9nF30sEAMx9HJXDj/chsrIRt7t/8tWMcCxB
# YKqxYxhElRp2Yn72gLD76GSmM9GJB+G9t+ZDpBi4pncB4Q+UDCEdslQpJYls5Q5S
# UUd0viastkF13nqsX40/ybzTQRESW+UQUOsxxcpyFiIJ33xMdT9j7CFfxCBRa2+x
# q4aLT8LWRV+dIPyhHsXAj6KxfgommfXkaS+YHS312amyHeUbAgMBAAGjggE6MIIB
# NjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBTs1+OC0nFdZEzfLmc/57qYrhwP
# TzAfBgNVHSMEGDAWgBRF66Kv9JLLgjEtUYunpyGd823IDzAOBgNVHQ8BAf8EBAMC
# AYYweQYIKwYBBQUHAQEEbTBrMCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdp
# Y2VydC5jb20wQwYIKwYBBQUHMAKGN2h0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNv
# bS9EaWdpQ2VydEFzc3VyZWRJRFJvb3RDQS5jcnQwRQYDVR0fBD4wPDA6oDigNoY0
# aHR0cDovL2NybDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0QXNzdXJlZElEUm9vdENB
# LmNybDARBgNVHSAECjAIMAYGBFUdIAAwDQYJKoZIhvcNAQEMBQADggEBAHCgv0Nc
# Vec4X6CjdBs9thbX979XB72arKGHLOyFXqkauyL4hxppVCLtpIh3bb0aFPQTSnov
# Lbc47/T/gLn4offyct4kvFIDyE7QKt76LVbP+fT3rDB6mouyXtTP0UNEm0Mh65Zy
# oUi0mcudT6cGAxN3J0TU53/oWajwvy8LpunyNDzs9wPHh6jSTEAZNUZqaVSwuKFW
# juyk1T3osdz9HNj0d1pcVIxv76FQPfx2CWiEn2/K2yCNNWAcAgPLILCsWKAOQGPF
# mCLBsln1VWvPJ6tsds5vIy30fnFqI2si/xK4VC0nftg62fC2h5b9W9FcrBjDTZ9z
# twGpn1eqXijiuZQwggW0MIIDnKADAgECAhAOxitIKuZQm69NGxw+uiH/MA0GCSqG
# SIb3DQEBDAUAMGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5j
# LjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBDb2RlIFNpZ25pbmcgUlNB
# NDA5NiBTSEEzODQgMjAyMSBDQTEwHhcNMjYwNTE2MDAwMDAwWhcNMjcwODE3MjM1
# OTU5WjCBhjELMAkGA1UEBhMCVVMxEzARBgNVBAgTCkNhbGlmb3JuaWExFjAUBgNV
# BAcTDU1pc3Npb24gVmllam8xJDAiBgNVBAoTG1JpY2hhcmQgTS4gSGlja3MgQ29u
# c3VsdGluZzEkMCIGA1UEAxMbUmljaGFyZCBNLiBIaWNrcyBDb25zdWx0aW5nMFkw
# EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEOooTPiege6mCA4AriPO+Xh3mymiiZ+3k
# kn31uJifB2ojzzfY7VkAVKhgj+rcVBnofnj2b8OhvAJ4YaQ2Iwuc6aOCAgMwggH/
# MB8GA1UdIwQYMBaAFGg34Ou2O/hfEYb7/mF7CIhl9E5CMB0GA1UdDgQWBBQJvGhl
# Ahwi6UKROatrFKBmPLmd5TA+BgNVHSAENzA1MDMGBmeBDAEEATApMCcGCCsGAQUF
# BwIBFhtodHRwOi8vd3d3LmRpZ2ljZXJ0LmNvbS9DUFMwDgYDVR0PAQH/BAQDAgeA
# MBMGA1UdJQQMMAoGCCsGAQUFBwMDMIG1BgNVHR8Ega0wgaowU6BRoE+GTWh0dHA6
# Ly9jcmwzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydFRydXN0ZWRHNENvZGVTaWduaW5n
# UlNBNDA5NlNIQTM4NDIwMjFDQTEuY3JsMFOgUaBPhk1odHRwOi8vY3JsNC5kaWdp
# Y2VydC5jb20vRGlnaUNlcnRUcnVzdGVkRzRDb2RlU2lnbmluZ1JTQTQwOTZTSEEz
# ODQyMDIxQ0ExLmNybDCBlAYIKwYBBQUHAQEEgYcwgYQwJAYIKwYBBQUHMAGGGGh0
# dHA6Ly9vY3NwLmRpZ2ljZXJ0LmNvbTBcBggrBgEFBQcwAoZQaHR0cDovL2NhY2Vy
# dHMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VHJ1c3RlZEc0Q29kZVNpZ25pbmdSU0E0
# MDk2U0hBMzg0MjAyMUNBMS5jcnQwCQYDVR0TBAIwADANBgkqhkiG9w0BAQwFAAOC
# AgEAbaKnnRcJAMHjuWSc2PG/QhJ0jj4hQVwJIbddYDJNxPmD0cxuuorSiR9gX2nl
# ajqNI9N7Kl+FB3oheRTGh/wp4JgZMpCq0qS0zGJ/N6Js+HmVtbkFaPyYxJMXbIWq
# p9zKkoXtSXkpR6nGZnzYkn3EBcRlu4R6hIJHzM/C2PUztH/Hd4fGIryyD69iHvKx
# zotYdlHHY6+X1ACaQnuCz3TLxs3/CDKhPUXesKcISnXHmm4uCwyVdtGyl7wPuZVk
# +rfCIOeWn+XG5J7L8xwhXCPSJ5fKJ5m8/H5cICLR0I7hI4SUiybE1nG5CZ1hKhbW
# abSfNer1dHH/vSYi80YGXCej/88vZeCGQ9/rrjugsg0yN7WCPqNKjEMTYGWkrt37
# lp4cJqULS+alUbL6x1HBdoBStDE2CFmPivL7cCCtnudqCA6b3XB416/FlRo8t4Lw
# Dc2ty+RDKirWM84Zj3ANTVs5fi43rxClBQwngGdqi5TjriKHGTkEKYRIFTViy6Ie
# JDIboOkCFJU5vM7Curvh4rQnw+aM4CyjwnDwnzwcKQVZC3Iy1T4h/FvmpSgu5ouM
# wjdzaR3cSh4OPDRrfBl1YIOoZEOHcshCaHDC46t8+UyAf70BMlrB7Nj84ORTuKTi
# IlU062VzGeREc1KHJqp/S3/NtArpVUVQEgibRxQ99KJCOV8wggawMIIEmKADAgEC
# AhAIrUCyYNKcTJ9ezam9k67ZMA0GCSqGSIb3DQEBDAUAMGIxCzAJBgNVBAYTAlVT
# MRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5j
# b20xITAfBgNVBAMTGERpZ2lDZXJ0IFRydXN0ZWQgUm9vdCBHNDAeFw0yMTA0Mjkw
# MDAwMDBaFw0zNjA0MjgyMzU5NTlaMGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5E
# aWdpQ2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBDb2Rl
# IFNpZ25pbmcgUlNBNDA5NiBTSEEzODQgMjAyMSBDQTEwggIiMA0GCSqGSIb3DQEB
# AQUAA4ICDwAwggIKAoICAQDVtC9C0CiteLdd1TlZG7GIQvUzjOs9gZdwxbvEhSYw
# n6SOaNhc9es0JAfhS0/TeEP0F9ce2vnS1WcaUk8OoVf8iJnBkcyBAz5NcCRks43i
# CH00fUyAVxJrQ5qZ8sU7H/Lvy0daE6ZMswEgJfMQ04uy+wjwiuCdCcBlp/qYgEk1
# hz1RGeiQIXhFLqGfLOEYwhrMxe6TSXBCMo/7xuoc82VokaJNTIIRSFJo3hC9FFdd
# 6BgTZcV/sk+FLEikVoQ11vkunKoAFdE3/hoGlMJ8yOobMubKwvSnowMOdKWvObar
# YBLj6Na59zHh3K3kGKDYwSNHR7OhD26jq22YBoMbt2pnLdK9RBqSEIGPsDsJ18eb
# MlrC/2pgVItJwZPt4bRc4G/rJvmM1bL5OBDm6s6R9b7T+2+TYTRcvJNFKIM2KmYo
# X7BzzosmJQayg9Rc9hUZTO1i4F4z8ujo7AqnsAMrkbI2eb73rQgedaZlzLvjSFDz
# d5Ea/ttQokbIYViY9XwCFjyDKK05huzUtw1T0PhH5nUwjewwk3YUpltLXXRhTT8S
# kXbev1jLchApQfDVxW0mdmgRQRNYmtwmKwH0iU1Z23jPgUo+QEdfyYFQc4UQIyFZ
# YIpkVMHMIRroOBl8ZhzNeDhFMJlP/2NPTLuqDQhTQXxYPUez+rbsjDIJAsxsPAxW
# EQIDAQABo4IBWTCCAVUwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQUaDfg
# 67Y7+F8Rhvv+YXsIiGX0TkIwHwYDVR0jBBgwFoAU7NfjgtJxXWRM3y5nP+e6mK4c
# D08wDgYDVR0PAQH/BAQDAgGGMBMGA1UdJQQMMAoGCCsGAQUFBwMDMHcGCCsGAQUF
# BwEBBGswaTAkBggrBgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQuY29tMEEG
# CCsGAQUFBzAChjVodHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGlnaUNlcnRU
# cnVzdGVkUm9vdEc0LmNydDBDBgNVHR8EPDA6MDigNqA0hjJodHRwOi8vY3JsMy5k
# aWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkUm9vdEc0LmNybDAcBgNVHSAEFTAT
# MAcGBWeBDAEDMAgGBmeBDAEEATANBgkqhkiG9w0BAQwFAAOCAgEAOiNEPY0Idu6P
# vDqZ01bgAhql+Eg08yy25nRm95RysQDKr2wwJxMSnpBEn0v9nqN8JtU3vDpdSG2V
# 1T9J9Ce7FoFFUP2cvbaF4HZ+N3HLIvdaqpDP9ZNq4+sg0dVQeYiaiorBtr2hSBh+
# 3NiAGhEZGM1hmYFW9snjdufE5BtfQ/g+lP92OT2e1JnPSt0o618moZVYSNUa/tcn
# P/2Q0XaG3RywYFzzDaju4ImhvTnhOE7abrs2nfvlIVNaw8rpavGiPttDuDPITzgU
# kpn13c5UbdldAhQfQDN8A+KVssIhdXNSy0bYxDQcoqVLjc1vdjcshT8azibpGL6Q
# B7BDf5WIIIJw8MzK7/0pNVwfiThV9zeKiwmhywvpMRr/LhlcOXHhvpynCgbWJme3
# kuZOX956rEnPLqR0kq3bPKSchh/jwVYbKyP/j7XqiHtwa+aguv06P0WmxOgWkVKL
# QcBIhEuWTatEQOON8BUozu3xGFYHKi8QxAwIZDwzj64ojDzLj4gLDb879M4ee47v
# tevLt/B3E+bnKD+sEq6lLyJsQfmCXBVmzGwOysWGw/YmMwwHS6DTBwJqakAwSEs0
# qFEgu60bhQjiWQ1tygVQK+pKHJ6l/aCnHwZ05/LWUpD9r4VIIflXO7ScA+2GRfS0
# YW6/aOImYIbqyK+p/pQd52MbOoZWeE4wgga0MIIEnKADAgECAhANx6xXBf8hmS5A
# QyIMOkmGMA0GCSqGSIb3DQEBCwUAMGIxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxE
# aWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xITAfBgNVBAMT
# GERpZ2lDZXJ0IFRydXN0ZWQgUm9vdCBHNDAeFw0yNTA1MDcwMDAwMDBaFw0zODAx
# MTQyMzU5NTlaMGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5j
# LjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3RhbXBpbmcgUlNB
# NDA5NiBTSEEyNTYgMjAyNSBDQTEwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIK
# AoICAQC0eDHTCphBcr48RsAcrHXbo0ZodLRRF51NrY0NlLWZloMsVO1DahGPNRcy
# bEKq+RuwOnPhof6pvF4uGjwjqNjfEvUi6wuim5bap+0lgloM2zX4kftn5B1IpYzT
# qpyFQ/4Bt0mAxAHeHYNnQxqXmRinvuNgxVBdJkf77S2uPoCj7GH8BLuxBG5AvftB
# dsOECS1UkxBvMgEdgkFiDNYiOTx4OtiFcMSkqTtF2hfQz3zQSku2Ws3IfDReb6e3
# mmdglTcaarps0wjUjsZvkgFkriK9tUKJm/s80FiocSk1VYLZlDwFt+cVFBURJg6z
# MUjZa/zbCclF83bRVFLeGkuAhHiGPMvSGmhgaTzVyhYn4p0+8y9oHRaQT/aofEnS
# 5xLrfxnGpTXiUOeSLsJygoLPp66bkDX1ZlAeSpQl92QOMeRxykvq6gbylsXQskBB
# BnGy3tW/AMOMCZIVNSaz7BX8VtYGqLt9MmeOreGPRdtBx3yGOP+rx3rKWDEJlIqL
# XvJWnY0v5ydPpOjL6s36czwzsucuoKs7Yk/ehb//Wx+5kMqIMRvUBDx6z1ev+7ps
# NOdgJMoiwOrUG2ZdSoQbU2rMkpLiQ6bGRinZbI4OLu9BMIFm1UUl9VnePs6BaaeE
# WvjJSjNm2qA+sdFUeEY0qVjPKOWug/G6X5uAiynM7Bu2ayBjUwIDAQABo4IBXTCC
# AVkwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU729TSunkBnx6yuKQVvYv
# 1Ensy04wHwYDVR0jBBgwFoAU7NfjgtJxXWRM3y5nP+e6mK4cD08wDgYDVR0PAQH/
# BAQDAgGGMBMGA1UdJQQMMAoGCCsGAQUFBwMIMHcGCCsGAQUFBwEBBGswaTAkBggr
# BgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQuY29tMEEGCCsGAQUFBzAChjVo
# dHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkUm9vdEc0
# LmNydDBDBgNVHR8EPDA6MDigNqA0hjJodHRwOi8vY3JsMy5kaWdpY2VydC5jb20v
# RGlnaUNlcnRUcnVzdGVkUm9vdEc0LmNybDAgBgNVHSAEGTAXMAgGBmeBDAEEAjAL
# BglghkgBhv1sBwEwDQYJKoZIhvcNAQELBQADggIBABfO+xaAHP4HPRF2cTC9vgvI
# tTSmf83Qh8WIGjB/T8ObXAZz8OjuhUxjaaFdleMM0lBryPTQM2qEJPe36zwbSI/m
# S83afsl3YTj+IQhQE7jU/kXjjytJgnn0hvrV6hqWGd3rLAUt6vJy9lMDPjTLxLgX
# f9r5nWMQwr8Myb9rEVKChHyfpzee5kH0F8HABBgr0UdqirZ7bowe9Vj2AIMD8liy
# rukZ2iA/wdG2th9y1IsA0QF8dTXqvcnTmpfeQh35k5zOCPmSNq1UH410ANVko43+
# Cdmu4y81hjajV/gxdEkMx1NKU4uHQcKfZxAvBAKqMVuqte69M9J6A47OvgRaPs+2
# ykgcGV00TYr2Lr3ty9qIijanrUR3anzEwlvzZiiyfTPjLbnFRsjsYg39OlV8cipD
# oq7+qNNjqFzeGxcytL5TTLL4ZaoBdqbhOhZ3ZRDUphPvSRmMThi0vw9vODRzW6Ax
# nJll38F0cuJG7uEBYTptMSbhdhGQDpOXgpIUsWTjd6xpR6oaQf/DJbg3s6KCLPAl
# Z66RzIg9sC+NJpud/v4+7RWsWCiKi9EOLLHfMR2ZyJ/+xhCx9yHbxtl5TPau1j/1
# MIDpMPx0LckTetiSuEtQvLsNz3Qbp7wGWqbIiOWCnb5WqxL3/BAPvIXKUjPSxyZs
# q8WhbaM2tszWkPZPubdcMIIG7TCCBNWgAwIBAgIQCE/cM09+RU7bww+P+ZIYNTAN
# BgkqhkiG9w0BAQsFADBpMQswCQYDVQQGEwJVUzEXMBUGA1UEChMORGlnaUNlcnQs
# IEluYy4xQTA/BgNVBAMTOERpZ2lDZXJ0IFRydXN0ZWQgRzQgVGltZVN0YW1waW5n
# IFJTQTQwOTYgU0hBMjU2IDIwMjUgQ0ExMB4XDTI2MDgwNTAwMDAwMFoXDTM3MTEw
# NDIzNTk1OVowYzELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lDZXJ0LCBJbmMu
# MTswOQYDVQQDEzJEaWdpQ2VydCBTSEEyNTYgUlNBNDA5NiBUaW1lc3RhbXAgUmVz
# cG9uZGVyIDIwMjYgMTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBALZ7
# pvLJ/s1K+NSbTGWz/TjGMPh8CQ6RucZCLv5anHzWJjF/NWJrFIhy24fcpKXlgRik
# y4WAawDfU3YP0BMxt9l3Dm5oCG5Z69AqEN1kgHg2epx+l+lZBcmJCcN0ASURML5u
# FIS80sZsDwO3BSkUxDjLJhBI+qiZP3aixAC/qEGLjsBNlLol9VZ7pfGEXiMlneJI
# C5/YKuizVzNFKZZEeoy/0B8Zm+nzKBgSWG52lCO1w+nCg6XpCtklTJXeIg283hw7
# TmmsZXR+SMbjbrEOvZ3fP2VxIgeR28Y90ZStd3F9VuA5RVynb/whITPAo9b75Zr4
# Ta6Mj3URm26QZYMn/FnbuTegcoRcFEZ9FOqM5T6MTdtr/n74lIT/ug0eeOzmZ6QT
# Fg33otX+bFRsIolvykE1jive4PuESaT8zzVeFWDAMDtozNgLctkGD1ZjkEyZtJrL
# l5ya0m5doH/ScpaZCZVl6pNUOCybMc/kxC6EAmSJY24L0yYKD1Nkddsnb/ItVKi/
# 2nXpQNMu1PT5prW83vV8d67WowuUs0HdY4H8AMLGvdL/WHEj3ZnqMqAQQP9u3Ai9
# t+5eQ02GDwy0ODjdzi0xlp70W+ow63/0++YDEX1M0iwgUHwbrJvfpklkZQvw3+kv
# 3vUPItdwroczk9icflf55W1zOEKAcJVAIXpcMCU9AgMBAAGjggGVMIIBkTAMBgNV
# HRMBAf8EAjAAMB0GA1UdDgQWBBQUyWOKMC7USvtulPPm40B+9ezN4jAfBgNVHSME
# GDAWgBTvb1NK6eQGfHrK4pBW9i/USezLTjAOBgNVHQ8BAf8EBAMCB4AwFgYDVR0l
# AQH/BAwwCgYIKwYBBQUHAwgwgZUGCCsGAQUFBwEBBIGIMIGFMCQGCCsGAQUFBzAB
# hhhodHRwOi8vb2NzcC5kaWdpY2VydC5jb20wXQYIKwYBBQUHMAKGUWh0dHA6Ly9j
# YWNlcnRzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydFRydXN0ZWRHNFRpbWVTdGFtcGlu
# Z1JTQTQwOTZTSEEyNTYyMDI1Q0ExLmNydDBfBgNVHR8EWDBWMFSgUqBQhk5odHRw
# Oi8vY3JsMy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkRzRUaW1lU3RhbXBp
# bmdSU0E0MDk2U0hBMjU2MjAyNUNBMS5jcmwwIAYDVR0gBBkwFzAIBgZngQwBBAIw
# CwYJYIZIAYb9bAcBMA0GCSqGSIb3DQEBCwUAA4ICAQCNxTphHp1SCt+ZrAmAfn0o
# QLFr0mLywSLaDXQIENoyKqxrFbJblzCVP/pkXmwXOdrOpWygLzlT12os5ipDCy35
# RBCg2UMeApEtrfGhz45F4Wt4WGdNdIbRWt3YTYJmpR+b7lr4d7Uwn+H600u4D7Rn
# OGf8Wj4UNgAdZkfHhHv1mx9EVh71SJelcEN/oORSjXzdjfw1iZH9d8Nh/thn6hH2
# 3d+VsPAr6GAYyzSA02nXD1nYLI7Ijmiv+xLCiYC41DSFYL3GhTiy0PxpawPtGRya
# BVGzq+UiTfM8pD7KVyF5aQyWP4KhVGUUTnmm/RlYJoW3TiXA/+t0YcT2oRVBm3JE
# TjajHug2AL+v5jhtKVnd3D0rbHXEu27o+Q8p4sEWPMqKDB+qbceb6T/6WcwTwXmQ
# 9lOCLLYcsQeSWmvKqzpAec9etE14jOQAzLKWdE3w/TCaKtLRaRT7LCkRYVnhA2D7
# 3FLje1O5b3HR5eHs0NzU/+xX7NbEdcofy0W3Wdwd1XOqtlpg/JgwtKfZM5dqO94l
# bUveOiJBI+xZEbGRsMNbXmMREUTgu+Oca7Y73MPWcslIx2VhkSKSXjDbD6rgg39H
# 5Mh7QfieAIjWagkJNt68Yfim6cjEzVSiLSeZfdkr5dtFPTW6jATlWJdYeeDRGCya
# tf8R1hSjzSvdN8yWQPT9gzGCBJ0wggSZAgEBMH0waTELMAkGA1UEBhMCVVMxFzAV
# BgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVk
# IEc0IENvZGUgU2lnbmluZyBSU0E0MDk2IFNIQTM4NCAyMDIxIENBMQIQDsYrSCrm
# UJuvTRscProh/zANBglghkgBZQMEAgEFAKCBhDAYBgorBgEEAYI3AgEMMQowCKAC
# gAChAoAAMBkGCSqGSIb3DQEJAzEMBgorBgEEAYI3AgEEMBwGCisGAQQBgjcCAQsx
# DjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCCDEDbuwoPJYOob5aQtHmi6
# ctQ4KgmBTxLHqKBWVqt8NTALBgcqhkjOPQIBBQAESDBGAiEAsILo/+zBM+GJa6aR
# Wx/0v37C4d5egPVy53ovgDsKpC8CIQCUaSRo4wiqJbzHmzERDClZKvq3+IKac2nY
# TAtepQVDzKGCAyYwggMiBgkqhkiG9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNV
# BAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNl
# cnQgVHJ1c3RlZCBHNCBUaW1lU3RhbXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBD
# QTECEAhP3DNPfkVO28MPj/mSGDUwDQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0B
# CQMxCwYJKoZIhvcNAQcBMBwGCSqGSIb3DQEJBTEPFw0yNjEyMjIyMjEyMjZaMC8G
# CSqGSIb3DQEJBDEiBCDcmHZG1aWBm8F611G5U1YuR1BVpOlrP12jAoZhL6AWuTAN
# BgkqhkiG9w0BAQEFAASCAgB6CwwTdVcHyDHA5id+XxUMq7VKMsEGx1Lfp73lnYPG
# FCsv7V2ekJM9agAY7Q+/2AjfYAOipT1su3PW7kyyBg55WrWQG39UbNSaL9Iem9Aq
# R4MWQ4hqWP8e0GUUbonNx68GYQk0aPKVWXBZonIbUfrxcj48PDij+t8XZp99VX8I
# uk7eqrk0E+K4wbp44lG2xsjHFFm16k1F7nbOQTr1I8OFOLMQZRzSLAg4EJzrNbej
# hnu2kh1W3T3sIJI9nASbEM81Y1ZzJ/d5CTpYRHFn3OFrJi77U1C8MM04XUmmH/j8
# aR4vO7b4Kh8tkyX2HATvvvRKvjx6i9rD1orTLQGogZ5WXJ2+BsCpD4XP3zduuYqH
# bxflVH+09E06nyHNfAZOtMclPUWwLUg/CNUNK3L9+p4Q/LoTTtXjvRzFA5ctE5LZ
# ByHTCJq17kYbHxS4PuI+9ERqDI+4U61SSkAOkjlfrIpphlsuJS8d67ZXx4rAfcyg
# 1fM0yI8hp5zG+jhL0QjQuA5m6n3ktJwqBcorQeC5rMqd5LbrYAqeV3tGVo+aIvRI
# fc2ekY4sjRWiRe5LGlUiC2KOIT0l38tq8XYoIwHcntrefPQYti4i7d7+fNUkHgo4
# YJWKKyiF3pqhiuHhX9Xtd+8x8590u+vwbIPPV1YLosx3f3g1yRj2MHANGIpun9Iy
# wQ==
# SIG # End signature block
