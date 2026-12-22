# GSA

[![License](https://img.shields.io/badge/License-MIT-green)](https://github.com/richardhicks/gsa/blob/main/LICENSE)

PowerShell scripts and tools for administrators deploying, configuring, and troubleshooting Microsoft Entra Global Secure Access (GSA).

## Description

This repository is a collection of tools designed to help administrators working with Microsoft Entra Global Secure Access (GSA), Microsoft's Security Service Edge (SSE) solution. It includes scripts for deploying the GSA client, publishing resources with Microsoft Entra Private Access and for optimizing and troubleshooting GSA components such as the Entra Private Network Connector. Additional tools will be added over time.

## Scripts

| Script                           | Description                                                                                                                                       |
| -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Install-GSAClient.ps1`          | Silently installs the Global Secure Access client with Intune and configures Windows to prefer IPv4 over IPv6                                     |
| `New-GSADomainControllerApp.ps1` | Creates a hidden, unassigned Private Access enterprise application, with client access off, that publishes domain controllers for Kerberos SSO    |
| `Set-PncDynamicPortRange.ps1`    | Configures TCP auto-reuse and UDP dynamic port ranges to prevent port exhaustion on servers running the Microsoft Entra Private Network Connector |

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

Because the application is an infrastructure service, the script hides it from My Apps and the Microsoft 365 app launcher, requires assignment, and does not assign any users or groups. Review the application in the Entra admin center and assign synchronized users or groups when approved. New applications are also created with client access turned off (see [Client access](#client-access)). IPv6 addresses are never published, since GSA does not support IPv6.

Microsoft recommends publishing only the domain controllers in the Active Directory site where the connectors are installed, so by default you supply them with `-DomainController`. Use `-AllDomainControllers` to publish every domain controller in the forest instead, then delete the segments for domain controllers outside the connectors' AD site before enabling client access.

#### Installation

The script is published in the [PowerShell Gallery](https://www.powershellgallery.com/packages/New-GSADomainControllerApp). Install it with either command:

```
# PowerShellGet
Install-Script -Name New-GSADomainControllerApp

# PSResourceGet
Install-PSResource -Name New-GSADomainControllerApp
```

Either command also installs the Microsoft.Graph.Authentication module if it is missing. The ActiveDirectory module is not available in the PowerShell Gallery. Install it with RSAT, for example `Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0` on Windows clients or `Install-WindowsFeature -Name RSAT-AD-PowerShell` on Windows Server.

Installed scripts are saved to the PowerShell scripts folder. When that folder is in your `PATH` (`Install-Script` offers to add it the first time), you can run `New-GSADomainControllerApp.ps1` from any location. To update to the latest version, run `Update-Script -Name New-GSADomainControllerApp` or `Update-PSResource -Name New-GSADomainControllerApp`. You can also download the script directly from this repository.

#### Connector group

By default, the application is bound to the default connector group. The script finds the group by its `isDefault` property, so it works even if the group was renamed. Use `-ConnectorGroupName` to bind the application to a different group. The application is bound even if the group has no active connectors, so you can create it before the connectors are installed. In that case, the script shows a warning.

When the application is in the default connector group, the summary helps you plan the next step:

- If the default group has no active connectors, a warning reminds you to reassign the application to the connector group for the domain controllers' AD site when that group is ready.
- If the default group has active connectors, the next steps note that best practice is to use the default group only for staging. Consider moving those connectors to a connector group for their AD site.

#### Client access

The script creates new applications with **Enable access with Global Secure Access client** (`isAccessibleViaZTNAClient`) turned off. As soon as client access is on, every Global Secure Access client enabled for Private Access receives the application's segments, even if no users or groups are assigned. Clients then capture traffic to the domain controllers, and users who are not assigned are blocked and see access notifications. Keeping client access off lets you review the segments and assign users or groups first.

When you're ready, rerun the script with `-UpdateExisting -EnableClientAccess`, or turn the setting on in the application's network access properties in the Entra admin center. The script turns on client access after it adds any missing segments, so clients receive the full set at once, and reads the setting back to confirm it was applied. If no users or groups are assigned, the script warns before turning it on. If client access can't be enabled, the script warns and exits with code 1.

#### Device Access

Use `-EnableDeviceAccess` to turn on **Enable Device Access with Global Secure Access** for the application. Device Access lets Microsoft Entra joined and hybrid joined Windows devices reach the domain controllers before a user signs in. The script reads the setting back to confirm it was applied. If the setting can't be enabled, for example because the preview isn't available in the tenant, the script warns, still adds the segments, and exits with code 1. Enabling Device Access does not change client access. Afterward, add the application to a Device Access profile and assign the profile to devices. The script does not create the profile. Device Access is in preview.

#### Updating an existing application

If an application with the same name exists, the script stops unless `-UpdateExisting` is specified. With `-UpdateExisting`, it adds missing segments and reports segments that differ or are not part of the run. It never deletes anything, never moves the application to another connector group, and never turns client access or Device Access off. Client access and Device Access keep their current settings unless you specify `-EnableClientAccess` or `-EnableDeviceAccess`. Changes an administrator made to the hidden and assignment required settings are kept; use `-ResetAppSettings` to restore them. Rerun with `-UpdateExisting` to finish an application after a partial failure. The script supports `-WhatIf`.

```
# Create the application for two domain controllers in the default connector group (client access off)
.\New-GSADomainControllerApp.ps1 -DomainController dc1, dc2

# After reviewing the segments and assigning users or groups, turn on client access
.\New-GSADomainControllerApp.ps1 -DomainController dc1, dc2 -UpdateExisting -EnableClientAccess

# Create the application in a specific connector group
.\New-GSADomainControllerApp.ps1 -DomainController dc1, dc2 -ConnectorGroupName 'HQ Connectors'

# Create the application with Device Access enabled
.\New-GSADomainControllerApp.ps1 -DomainController dc1, dc2 -EnableDeviceAccess

# Preview the changes without making them
.\New-GSADomainControllerApp.ps1 -DomainController dc1, dc2 -WhatIf

# Add a domain controller to the existing application
.\New-GSADomainControllerApp.ps1 -DomainController dc3 -UpdateExisting

# Enable Device Access on the existing application
.\New-GSADomainControllerApp.ps1 -DomainController dc1, dc2 -UpdateExisting -EnableDeviceAccess
```

More information:

- [Use Kerberos SSO with Microsoft Entra Private Access](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-configure-kerberos-sso#publish-domain-controllers)
- [Create a Device Access profile](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-create-device-access-profile)

### Set-PncDynamicPortRange.ps1

Servers running the Microsoft Entra Private Network Connector service (WAPCSvc) may exhaust the default Windows dynamic port range under heavy load, resulting in failed connections. This script makes the following changes over IPv4 and IPv6:

- **TCP:** Sets the dynamic port range to the Windows default (49152-65535) and configures an auto-reuse port range (10000-47000). Auto-reuse lets a single local port be used for simultaneous connections to different destinations. Microsoft documents an auto-reuse range of 10000-49151, but that range includes TCP port 47001, which prevents Windows Remote Management (WinRM) from listening, so the script ends the range at 47000.
- **UDP:** Expands the dynamic port range to 10000-65534. Auto-reuse does not apply to UDP.

Before making changes, the script checks that:

- The Entra Private Network Connector service is present and running.
- This version of Windows supports a TCP auto-reuse port range, and the Internet, Datacenter, and Compat TCP settings exist.
- No services are listening on TCP ports in the auto-reuse range, and no excluded TCP port ranges overlap it. Services cannot listen on those ports after the change.

The script makes no changes if any check fails, or if it cannot query listening ports or excluded port ranges. Use `-Force` to continue when listening ports or excluded ranges are reported. Review the warnings first. The script supports `-WhatIf`. A server restart is required for the changes to take effect.

A timestamped transcript is written to `%ProgramData%\RMHCI\PowerShell`, and the script exits with code 1 on failure.

> **Upgrading from version 1.0:** Version 1.0 expanded the TCP dynamic port range to 10000-65535. Run version 1.1 on those servers to restore the TCP default and configure auto-reuse. Windows services may have been assigned listening ports in the old expanded range, so `-Force` may be required. Those services move to the default range after the restart.

```
# Configure the port ranges
.\Set-PncDynamicPortRange.ps1

# Preview the changes without making them
.\Set-PncDynamicPortRange.ps1 -WhatIf

# Continue even if listening ports or excluded port ranges are found in the auto-reuse range
.\Set-PncDynamicPortRange.ps1 -Force
```

More information:

- [Preventing Port Exhaustion on Entra Private Network Connector Servers](https://directaccess.richardhicks.com/2025/11/11/preventing-port-exhaustion-on-entra-private-network-connector-servers/)
- [Configure dynamic and autoreuse TCP port ranges](https://learn.microsoft.com/en-us/entra/global-secure-access/concept-connectors#configure-dynamic-and-autoreuse-tcp-port-ranges)

## Requirements

- For `Set-PncDynamicPortRange.ps1`: Windows Server with the Microsoft Entra Private Network Connector installed, on a version of Windows that supports a TCP auto-reuse port range.
- Administrative privileges (for scripts that modify server configuration or services).
- For `Install-GSAClient.ps1`: `GlobalSecureAccessInstaller.exe` in the same folder as the script, deployed as an Intune Win32 app (or run elevated).
- For `New-GSADomainControllerApp.ps1`:
  - The ActiveDirectory module (RSAT) and the Microsoft.Graph.Authentication module (version 2.0.0 or later).
  - An account with the Application Administrator and Global Secure Access Administrator roles.
  - Delegated Microsoft Graph permissions: `Application.ReadWrite.All`, `Directory.ReadWrite.All`, and `NetworkAccess.Read.All`.
  - An active private network connector in the application's connector group before clients can reach the domain controllers. The application can be created before connectors are installed.
  - For `-EnableDeviceAccess`: Microsoft Entra joined or hybrid joined Windows devices with a Global Secure Access client that supports Device Access. Devices that are only domain joined aren't supported.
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
