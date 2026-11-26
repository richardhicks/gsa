# GSA

[![License](https://img.shields.io/badge/License-MIT-green)](https://github.com/richardhicks/gsa/blob/main/LICENSE)

PowerShell scripts and tools for administrators deploying, configuring, and troubleshooting Microsoft Entra Global Secure Access (GSA).

## Description

This repository is a collection of tools designed to help administrators working with Microsoft Entra Global Secure Access (GSA), Microsoft's Security Service Edge (SSE) solution. It includes scripts for deploying the GSA client, publishing resources with Microsoft Entra Private Access and for optimizing and troubleshooting GSA components such as the Entra Private Network Connector. Additional tools will be added over time.

## Scripts

| Script                           | Description                                                                                                            |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `Install-GSAClient.ps1`          | Silently installs the Global Secure Access client with Intune and configures Windows to prefer IPv4 over IPv6         |
| `New-GSADomainControllerApp.ps1` | Creates a hidden, unassigned Private Access enterprise application that publishes domain controllers for Kerberos SSO |
| `Set-PncDynamicPortRange.ps1`    | Expands the dynamic port range for TCP and UDP on servers running the Microsoft Entra Private Network Connector       |

### Install-GSAClient.ps1

This script performs a silent installation of the Global Secure Access client and is intended for deployment with Microsoft Intune as a Win32 app. Package it with `GlobalSecureAccessInstaller.exe` in the same folder.

Before installation, the script sets the prefer-IPv4-over-IPv6 bit (`0x20`) in the `DisabledComponents` registry value under `HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters`, preserving any other configured bits. This change requires a reboot to take effect. The script records a pending-reboot marker so later runs continue to report a reboot requirement until the device restarts.

The script validates the installer's Authenticode signature (Microsoft Corporation) before running it, and translates the installer's results to exit codes Intune understands:

| Exit code | Meaning                            |
| --------- | ---------------------------------- |
| 0         | Success                            |
| 3010      | Soft reboot required               |
| 1641      | Reboot initiated                   |
| 1618      | Another installation in progress   |
| 1602      | Signature validation failure       |
| 1603      | Fatal error                        |

A timestamped transcript is written to the Intune Management Extension logs folder (`%ProgramData%\Microsoft\IntuneManagementExtension\Logs`).

```
.\Install-GSAClient.ps1
```

More information: [Install the Global Secure Access client for Windows](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-install-windows-client)

### New-GSADomainControllerApp.ps1

Kerberos single sign-on with Microsoft Entra Private Access requires publishing Active Directory domain controllers as a Private Access application. This script creates a Global Secure Access enterprise application, binds it to a private network connector group, and adds TCP and UDP application segments for the FQDN and IPv4 address of each domain controller, using the ports Microsoft lists for domain controllers:

- TCP: 88, 135, 389, 445, 464, 636, 3268, 3269, 49152-65535
- UDP: 88, 123, 135, 389, 445, 464, 49152-65535

Because the application is an infrastructure service, the script hides it from My Apps and the Microsoft 365 app launcher, requires assignment, and does not assign any users or groups. Review the application in the Entra admin center and assign synchronized users or groups when approved. IPv6 addresses are never published, since GSA does not support IPv6.

Microsoft recommends publishing only the domain controllers in the Active Directory site where the connectors are installed, so by default you supply them with `-DomainController`. Use `-AllDomainControllers` to publish every domain controller in the forest instead.

If an application with the same name exists, the script stops unless `-UpdateExisting` is specified. With `-UpdateExisting`, it adds missing segments and reports segments that differ, but never deletes anything or moves the application to another connector group. Use `-ResetAppSettings` to restore the hidden and assignment required settings, and `-SkipConnectorCheck` to bind to a connector group that has no active connectors yet. The script supports `-WhatIf`.

```
# Create the application for two domain controllers
.\New-GSADomainControllerApp.ps1 -DomainController dc1, dc2 -ConnectorGroupName 'HQ Connectors'

# Preview the changes without making them
.\New-GSADomainControllerApp.ps1 -DomainController dc1, dc2 -ConnectorGroupName 'HQ Connectors' -WhatIf

# Add a domain controller to the existing application
.\New-GSADomainControllerApp.ps1 -DomainController dc3 -UpdateExisting
```

More information: [Use Kerberos SSO with Microsoft Entra Private Access](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-configure-kerberos-sso#publish-domain-controllers)

### Set-PncDynamicPortRange.ps1

Servers running the Microsoft Entra Private Network Connector service (WAPCSvc) may exhaust the default Windows dynamic port range under heavy load, resulting in failed connections. This script expands the dynamic port range for both TCP and UDP over IPv4 and IPv6 to ports 10000-65535, increasing the number of available ephemeral ports.

The script first validates that the Entra Private Network Connector service is present and running and makes no changes otherwise. A server restart is required for the changes to take effect.

```
.\Set-PncDynamicPortRange.ps1
```

More information: [Preventing Port Exhaustion on Entra Private Network Connector Servers](https://directaccess.richardhicks.com/2025/11/11/preventing-port-exhaustion-on-entra-private-network-connector-servers/)

## Requirements

- Windows Server with the Microsoft Entra Private Network Connector installed (`Set-PncDynamicPortRange.ps1`).
- Administrative privileges (for scripts that modify server configuration or services).
- For `Install-GSAClient.ps1`: `GlobalSecureAccessInstaller.exe` in the same folder as the script, deployed as an Intune Win32 app (or run elevated).
- For `New-GSADomainControllerApp.ps1`:
  - The ActiveDirectory module (RSAT) and the Microsoft.Graph.Authentication module (version 2.0.0 or later).
  - An account with the Application Administrator and Global Secure Access Administrator roles.
  - Delegated Microsoft Graph permissions: `Application.ReadWrite.All`, `Directory.ReadWrite.All`, and `NetworkAccess.Read.All`.
  - A private network connector group with at least one active connector, unless `-SkipConnectorCheck` is used.
  - The script uses the Microsoft Graph beta endpoint, which can change without notice.

## Author

**Richard Hicks** - [Richard M. Hicks Consulting, Inc.](https://www.richardhicks.com/)

- Website: <https://www.richardhicks.com/>
- GitHub: <https://github.com/richardhicks/gsa>
- X: [@richardhicks](https://x.com/richardhicks)

## License

This project is licensed under the [MIT License](https://github.com/richardhicks/gsa/blob/main/LICENSE).

## Copyright

© 2026 Richard M. Hicks Consulting, Inc. All rights reserved.
