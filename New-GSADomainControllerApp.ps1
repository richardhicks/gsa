<#

.SYNOPSIS
    Creates a hidden, unassigned Global Secure Access (Microsoft Entra Private Access) enterprise application that publishes Active Directory domain controllers to support Kerberos SSO.

.DESCRIPTION
    This script builds the domain controller publishing described in Microsoft's guidance for Kerberos SSO with Private Access. It creates a Global Secure Access enterprise application, binds it to a private network connector group, and adds application segments for each domain controller.

    For each domain controller, the script publishes its FQDN and the IPv4 address reported by Active Directory. Each destination gets one TCP segment and one UDP segment carrying the ports Microsoft lists for domain controllers:

    - TCP: 88, 135, 389, 445, 464, 636, 3268, 3269, 49152-65535
    - UDP: 88, 123, 135, 389, 445, 464, 49152-65535

    GSA does not support IPv6, so IPv6 addresses are never published.

    The application is an infrastructure service, so the script hides it from users (My Apps and the Microsoft 365 app launcher) and requires assignment. The script does not assign any users or groups. Review the application in the Entra admin center and assign synchronized users or groups when approved.

    Microsoft recommends publishing only the domain controllers in the Active Directory site where the Private Access connectors are installed. By default, you supply those domain controllers with -DomainController. Use -AllDomainControllers to publish every domain controller in the forest instead.

    If an application with the same name exists, the script stops unless -UpdateExisting is specified. With -UpdateExisting, the script adds missing segments, reports segments that differ or are not part of this run, and never deletes anything. It never moves the application to another connector group, and it keeps an administrator's changes to the hidden and assignment required settings unless -ResetAppSettings is specified. Rerun with -UpdateExisting to finish an application after a partial failure.

.PARAMETER DomainController
    One or more domain controllers to publish, by short name or FQDN. Each name is looked up in every domain in the forest. The script stops before making changes if any name is not a domain controller, matches more than one domain controller, or has no IPv4 address in Active Directory.

.PARAMETER AllDomainControllers
    Publishes every domain controller in every domain of the forest instead of a supplied list. Intended for single-site environments, or for administrators who will delete segments for domain controllers outside the connectors' AD site before assigning the application.

.PARAMETER ConnectorGroupName
    The name of the private network connector group to bind to a new application. The group must have at least one active connector, unless -SkipConnectorCheck is specified. Required unless -UpdateExisting is specified.

    With -UpdateExisting, this parameter is ignored and the application stays in its current connector group. The only exception is an existing application with no connector group, such as one left by a run that stopped early, which is bound to this group.

.PARAMETER ApplicationName
    The display name of the enterprise application. The default is 'Enterprise Domain Controllers'.

.PARAMETER TenantId
    The tenant ID (GUID) or a verified domain name of the Microsoft Entra tenant. Optional. If omitted, the script uses the tenant of the account you sign in with.

.PARAMETER UpdateExisting
    Updates an existing application with the same name instead of stopping. Adds missing segments, re-applies the Private Access setting, and reports segments that differ or are not part of this run. Nothing is deleted.

    The connector group is never changed. If 'Visible to users' or 'Assignment required' differ from the defaults this script sets, a warning is shown and the settings are left as they are. Use -ResetAppSettings to restore them.

.PARAMETER ResetAppSettings
    With -UpdateExisting, hides the application from users and requires assignment again, undoing changes made in the Entra admin center. New applications always get these settings, so this switch only affects existing applications.

.PARAMETER SkipConnectorCheck
    Binds the application to the connector group even if the group has no active connectors, with a warning instead of an error. Use this to stage the application before connectors are installed, or to bind it to a placeholder group and move it later. The connector group must still exist. To move the application to another group later, change the group in the Entra admin center. -UpdateExisting never moves it.

.INPUTS
    None.

.OUTPUTS
    System.Management.Automation.PSCustomObject

.EXAMPLE
    .\New-GSADomainControllerApp.ps1 -DomainController dc1, dc2 -ConnectorGroupName 'HQ Connectors'

    Creates the 'Enterprise Domain Controllers' application, binds it to the 'HQ Connectors' connector group, and publishes dc1 and dc2.

.EXAMPLE
    .\New-GSADomainControllerApp.ps1 -DomainController dc1.corp.example.com, dc2.corp.example.com -ConnectorGroupName 'HQ Connectors' -WhatIf

    Validates the domain controllers and the connector group, and shows the application and segments that would be created, without making changes.

.EXAMPLE
    .\New-GSADomainControllerApp.ps1 -AllDomainControllers -ConnectorGroupName 'HQ Connectors'

    Publishes every domain controller in the forest. Delete segments for domain controllers outside the connectors' AD site before assigning the application.

.EXAMPLE
    .\New-GSADomainControllerApp.ps1 -DomainController dc3 -UpdateExisting

    Adds dc3 to the existing 'Enterprise Domain Controllers' application. The connector group and the hidden and assignment required settings are not changed.

.EXAMPLE
    .\New-GSADomainControllerApp.ps1 -DomainController dc1, dc2 -UpdateExisting -ResetAppSettings

    Adds any missing segments for dc1 and dc2, and hides the existing application from users and requires assignment again.

.EXAMPLE
    .\New-GSADomainControllerApp.ps1 -DomainController dc1, dc2 -ConnectorGroupName 'Default' -SkipConnectorCheck

    Creates the application and binds it to the 'Default' connector group, even though the group has no active connectors yet.

.EXAMPLE
    .\New-GSADomainControllerApp.ps1 -DomainController dc5, dc6 -ConnectorGroupName 'Branch Connectors' -ApplicationName 'Enterprise Domain Controllers - Branch'

    Creates a separate application for the domain controllers in another site, bound to that site's connector group.

.LINK
    https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-configure-kerberos-sso#publish-domain-controllers

.LINK
    https://learn.microsoft.com/en-us/graph/tutorial-entra-private-access

.NOTES
    Version:        1.0
    Creation Date:  November 25, 2026
    Last Updated:   November 25, 2026
    Author:         Richard Hicks
    Organization:   Richard M. Hicks Consulting, Inc.
    Contact:        rich@richardhicks.com
    Website:        https://www.richardhicks.com/

    Requirements:
    - The ActiveDirectory module (RSAT) and the Microsoft.Graph.Authentication module.
    - An account with the Application Administrator and Global Secure Access Administrator roles.
    - Delegated Microsoft Graph permissions: Application.ReadWrite.All, Directory.ReadWrite.All (connector groups), and NetworkAccess.Read.All (forwarding profile check).
    - A private network connector group with at least one active connector.

    This script uses the Microsoft Graph beta endpoint, which can change without notice.

#>

#Requires -Version 5.1
#Requires -Modules ActiveDirectory
#Requires -Modules @{ ModuleName = 'Microsoft.Graph.Authentication'; ModuleVersion = '2.0.0' }

[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Specified')]

Param (

    [Parameter(Mandatory, ParameterSetName = 'Specified', HelpMessage = 'Enter the domain controllers in the connectors'' AD site.')]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9.-]*$')]
    [string[]]$DomainController,
    [Parameter(Mandatory, ParameterSetName = 'All')]
    [switch]$AllDomainControllers,
    [ValidateNotNullOrEmpty()]
    [string]$ConnectorGroupName,
    [ValidateNotNullOrEmpty()]
    [string]$ApplicationName = 'Enterprise Domain Controllers',
    [string]$TenantId,
    [switch]$UpdateExisting,
    [switch]$ResetAppSettings,
    [switch]$SkipConnectorCheck

)

#Region Logging

# Start transcript, including -WhatIf runs
$LogPath = Join-Path -Path $env:ProgramData -ChildPath 'RMHCI\PowerShell'
$LogFile = Join-Path -Path $LogPath -ChildPath "New-GSADomainControllerApp_$(Get-Date -Format 'yyyyMMdd-HHmmss').log"

If (-not (Test-Path -Path $LogPath)) {

    New-Item -Path $LogPath -ItemType Directory -Force -WhatIf:$false -Confirm:$false | Out-Null

}

Start-Transcript -Path $LogFile -WhatIf:$false -Confirm:$false | Out-Null
$ExitCode = 0

#EndRegion

#Region Functions

# Retry Graph requests that fail while a newly created object replicates across Entra ID
# Throttling (429) and service errors (503, 504) are retried by the Microsoft Graph SDK itself
Function Invoke-GraphRequestWithRetry {

    [CmdletBinding()]

    Param (

        [Parameter(Mandatory)]
        [hashtable]$Request,
        [int]$MaxAttempts = 6,
        [int]$DelaySeconds = 10

    )

    For ($Attempt = 1; $Attempt -le $MaxAttempts; $Attempt++) {

        Try {

            Return Invoke-MgGraphRequest @Request -ErrorAction Stop

        }

        Catch {

            $StatusCode = $null

            If ($_.Exception.Response) { $StatusCode = [int]$_.Exception.Response.StatusCode }

            $ErrorText = "$($_.ErrorDetails.Message) $($_.Exception.Message)"
            $IsReplicationDelay = ($StatusCode -eq 404) -or
                ($StatusCode -eq 400 -and $ErrorText -match 'not ?found|does ?not ?exist|does not reference a valid')

            If (-not $IsReplicationDelay -or $Attempt -eq $MaxAttempts) { Throw }
            Write-Verbose "Request failed with status $StatusCode (attempt $Attempt of $MaxAttempts). Retrying in $DelaySeconds seconds..."
            Start-Sleep -Seconds $DelaySeconds

        }

    }

}

# Return every item from a Graph collection, following @odata.nextLink
Function Get-GraphCollection {

    [CmdletBinding()]

    Param (

        [Parameter(Mandatory)]
        [string]$Uri

    )

    $NextUri = $Uri

    While ($NextUri) {

        $Response = Invoke-MgGraphRequest -Method GET -Uri $NextUri -ErrorAction Stop

        ForEach ($Item in $Response.value) { $Item }

        $NextUri = $Response.'@odata.nextLink'

    }

}

# Return the message from a Graph error, or the exception message
Function Get-GraphErrorMessage {

    [CmdletBinding()]

    [OutputType([string])]

    Param (

        [Parameter(Mandatory)]
        [System.Management.Automation.ErrorRecord]$ErrorRecord

    )

    # Invoke-MgGraphRequest puts the request line and headers ahead of the JSON body, so extract the JSON first
    $Details = "$($ErrorRecord.ErrorDetails.Message)"
    $JsonStart = $Details.IndexOf('{"error"')

    If ($JsonStart -ge 0) {

        Try {

            $GraphError = ($Details.Substring($JsonStart).Trim().TrimEnd('"') | ConvertFrom-Json -ErrorAction Stop).error

            If ($GraphError.message) { Return "$($GraphError.code): $($GraphError.message)" }

        }

        Catch {

            Write-Verbose 'The Graph error body could not be parsed.'

        }

    }

    Return $ErrorRecord.Exception.Message

}

# Find a connector group by name and confirm it has an active connector
Function Resolve-ConnectorGroup {

    [CmdletBinding()]

    Param (

        [Parameter(Mandatory)]
        [string]$Name,
        [Parameter(Mandatory)]
        [string]$GraphBaseUri,
        [switch]$AllowNoActiveConnector

    )

    $Groups = @(Get-GraphCollection -Uri "$GraphBaseUri/onPremisesPublishingProfiles/applicationProxy/connectorGroups" | Where-Object { $_.name -eq $Name })

    If ($Groups.Count -eq 0) { Throw "Connector group '$Name' was not found. No changes were made." }
    If ($Groups.Count -gt 1) { Throw "More than one connector group is named '$Name'. Rename one of them and run the script again. No changes were made." }

    $Group = $Groups[0]
    $Connectors = @(Get-GraphCollection -Uri "$GraphBaseUri/onPremisesPublishingProfiles/applicationProxy/connectorGroups/$($Group.id)/members")
    $ActiveConnectors = @($Connectors | Where-Object { $_.status -eq 'active' })

    If ($ActiveConnectors.Count -eq 0) {

        $NoConnectorMessage = "Connector group '$Name' has no active connectors ($($Connectors.Count) connector(s) in the group)."

        If (-not $AllowNoActiveConnector) { Throw "$NoConnectorMessage Use -SkipConnectorCheck to bind the application to it anyway. No changes were made." }

        Write-Warning "$NoConnectorMessage Clients can't reach the domain controllers until the group has an active connector, or the application is moved to another group."

    }

    Write-Verbose "Connector group '$Name' ($($Group.id)) has $($ActiveConnectors.Count) active connector(s)."
    Return $Group

}

# Expand single ports to the 'port-port' form Graph uses
Function ConvertTo-PortRange {

    [CmdletBinding()]

    [OutputType([string])]

    Param (

        [Parameter(Mandatory)]
        [string[]]$Port

    )

    ForEach ($Item in $Port) {

        If ($Item -match '-') { $Item } Else { "$Item-$Item" }

    }

}

# Normalize a port list for comparison
Function Get-PortKey {

    [CmdletBinding()]

    Param (

        [string[]]$Port

    )

    (@($Port) | ForEach-Object { "$_".Trim() } | Sort-Object) -join ','

}

# Convert a domain controller object to the properties the script uses
Function ConvertTo-DcRecord {

    [CmdletBinding()]

    Param (

        [Parameter(Mandatory)]
        $InputObject

    )

    [PSCustomObject]@{

        Name        = $InputObject.Name
        HostName    = $InputObject.HostName.ToLower()
        IPv4Address = $InputObject.IPv4Address
        Site        = $InputObject.Site
        Domain      = $InputObject.Domain

    }

}

# Return $true when the value is a valid IPv4 address
Function Test-IPv4Address {

    [CmdletBinding()]

    [OutputType([bool])]

    Param (

        [string]$Address

    )

    $Parsed = $null
    Return ([System.Net.IPAddress]::TryParse($Address, [ref]$Parsed) -and $Parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork)

}

#EndRegion

Try {

    # Creating an application needs a connector group. Fail before reading AD or signing in
    If (-not $UpdateExisting -and -not $ConnectorGroupName) {

        Throw '-ConnectorGroupName is required unless -UpdateExisting is specified. No changes were made.'

    }

    $GraphBeta = 'https://graph.microsoft.com/beta'
    $CustomAppTemplateId = '8adf8e6e-67b2-4cf2-a259-e3dc5476c621'

    # Ports from Microsoft's Kerberos SSO guidance for domain controllers
    $PortMap = [ordered]@{

        tcp = @(ConvertTo-PortRange -Port '88', '135', '389', '445', '464', '636', '3268', '3269', '49152-65535')
        udp = @(ConvertTo-PortRange -Port '88', '123', '135', '389', '445', '464', '49152-65535')

    }

    #Region Domain controllers

    # Collect the domain controllers before connecting to Graph, so bad input fails fast
    Write-Verbose 'Reading the Active Directory forest...'
    $ForestDomains = @((Get-ADForest -ErrorAction Stop).Domains)
    $DcList = [ordered]@{}

    If ($AllDomainControllers) {

        Write-Warning 'Microsoft recommends publishing only the domain controllers in the AD site where the Private Access connectors are installed. Every domain controller in the forest will be published. Delete segments for domain controllers in other sites before assigning the application.'

        ForEach ($Domain in $ForestDomains) {

            Try {

                $DomainDcs = @(Get-ADDomainController -Filter * -Server $Domain -ErrorAction Stop)

            }

            Catch {

                Write-Warning "Unable to read domain controllers from domain '$Domain'. Its domain controllers are skipped. $($_.Exception.Message)"
                Continue

            }

            ForEach ($Dc in $DomainDcs) {

                If (-not (Test-IPv4Address -Address $Dc.IPv4Address)) {

                    Write-Warning "Domain controller '$($Dc.HostName)' has no IPv4 address in Active Directory and is skipped."
                    Continue

                }

                $Record = ConvertTo-DcRecord -InputObject $Dc
                $DcList[$Record.HostName] = $Record

            }

        }

    }

    Else {

        $Problems = [System.Collections.Generic.List[string]]::new()
        $UnreachableDomains = [System.Collections.Generic.List[string]]::new()

        ForEach ($Name in $DomainController) {

            $Name = $Name.Trim().TrimEnd('.').ToLower()

            # FQDNs match on host name, short names match on the DC name
            $Filter = If ($Name.Contains('.')) { "HostName -eq '$Name'" } Else { "Name -eq '$Name'" }
            $Found = @()

            ForEach ($Domain in $ForestDomains) {

                If ($UnreachableDomains -contains $Domain) { Continue }

                Try {

                    $Found += @(Get-ADDomainController -Filter $Filter -Server $Domain -ErrorAction Stop)

                }

                Catch {

                    Write-Warning "Unable to search domain '$Domain'. It is skipped for the remaining lookups. $($_.Exception.Message)"
                    $UnreachableDomains.Add($Domain)

                }

            }

            If ($Found.Count -eq 0) {

                $Message = "'$Name' is not a domain controller in this forest."

                If ($UnreachableDomains.Count -gt 0) { $Message += " Domains that could not be searched: $($UnreachableDomains -join ', ')." }

                $Problems.Add($Message)
                Continue

            }

            If ($Found.Count -gt 1) {

                $Problems.Add("'$Name' matches more than one domain controller ($(($Found.HostName) -join ', ')). Specify the FQDN.")
                Continue

            }

            If (-not (Test-IPv4Address -Address $Found[0].IPv4Address)) {

                $Problems.Add("'$($Found[0].HostName)' has no IPv4 address in Active Directory.")
                Continue

            }

            $Record = ConvertTo-DcRecord -InputObject $Found[0]
            $DcList[$Record.HostName] = $Record

        }

        If ($Problems.Count -gt 0) {

            Throw "No changes were made. Fix these domain controller entries and run the script again:`n - $($Problems -join "`n - ")"

        }

    }

    If ($DcList.Count -eq 0) { Throw 'No domain controllers with an IPv4 address were found. No changes were made.' }

    # Process and report domain controllers in host name order. Numbers are padded so dc2 sorts before dc10
    $SortedDcs = [ordered]@{}
    $NaturalOrder = { [regex]::Replace($_, '\d+', { $args[0].Value.PadLeft(10, '0') }) }

    ForEach ($Key in ($DcList.Keys | Sort-Object -Property $NaturalOrder)) { $SortedDcs[$Key] = $DcList[$Key] }

    $DcList = $SortedDcs

    Write-Verbose "Domain controllers to publish: $($DcList.Keys -join ', ')."

    #EndRegion

    #Region Connect

    # Directory.ReadWrite.All is the least privileged delegated permission for connector groups
    $RequiredScopes = 'Application.ReadWrite.All', 'Directory.ReadWrite.All', 'NetworkAccess.Read.All'

    $ConnectParams = @{

        Scopes      = $RequiredScopes
        NoWelcome   = $true
        ErrorAction = 'Stop'

    }

    If ($TenantId) { $ConnectParams['TenantId'] = $TenantId }

    Write-Verbose 'Connecting to Microsoft Graph...'
    Connect-MgGraph @ConnectParams
    $Context = Get-MgContext

    # Confirm the permissions were granted before making changes
    $MissingScopes = @($RequiredScopes | Where-Object { $Context.Scopes -notcontains $_ })

    If ($MissingScopes.Count -gt 0) {

        Throw "The Graph session is missing these delegated permissions: $($MissingScopes -join ', '). Run Disconnect-MgGraph, then run the script again and consent to the permissions."

    }

    Try {

        $TenantName = (Invoke-MgGraphRequest -Method GET -Uri "$GraphBeta/organization?`$select=displayName" -ErrorAction Stop).value[0].displayName

    }

    Catch {

        $TenantName = 'Unknown'

    }

    Write-Information "Connected to tenant '$TenantName' ($($Context.TenantId)) as $($Context.Account)." -InformationAction Continue

    #EndRegion

    #Region Prerequisites

    # The Private Access forwarding profile must be enabled for clients to use the application
    Try {

        $ProfileFilter = [uri]::EscapeDataString("trafficForwardingType eq 'private'")
        $PrivateProfile = @(Get-GraphCollection -Uri "$GraphBeta/networkAccess/forwardingProfiles?`$filter=$ProfileFilter") | Select-Object -First 1

        If (-not $PrivateProfile) {

            Write-Warning 'The Private Access forwarding profile was not found. Confirm Global Secure Access is activated for this tenant.'

        }

        ElseIf ($PrivateProfile.state -ne 'enabled') {

            Write-Warning "The Private Access forwarding profile is '$($PrivateProfile.state)'. Clients can't reach the domain controllers until it is enabled (Global Secure Access > Connect > Traffic forwarding)."

        }

        Else {

            Write-Verbose 'The Private Access forwarding profile is enabled.'

        }

    }

    Catch {

        Write-Warning "Unable to check the Private Access forwarding profile. $(Get-GraphErrorMessage -ErrorRecord $_)"

    }

    #EndRegion

    #Region Application

    $AppFilter = [uri]::EscapeDataString("displayName eq '$($ApplicationName -replace "'", "''")'")
    $ExistingApps = @(Get-GraphCollection -Uri "$GraphBeta/applications?`$filter=$AppFilter&`$select=id,appId,displayName")

    If ($ExistingApps.Count -gt 1) { Throw "More than one application is named '$ApplicationName'. No changes were made." }

    If ($ExistingApps.Count -eq 1 -and -not $UpdateExisting) {

        Throw "An application named '$ApplicationName' already exists. Use -UpdateExisting to add missing segments to it, or -ApplicationName to create a different application. No changes were made."

    }

    $IsNewApp = $ExistingApps.Count -eq 0
    $AppObjectId = $null
    $SpObjectId = $null
    $AppCreated = $false
    $NeedsPublishing = $true
    $ConnectorGroup = $null
    $BoundGroupName = '(none)'

    # A new application needs a connector group. Resolve it before making any changes
    If ($IsNewApp) {

        If (-not $ConnectorGroupName) { Throw "Application '$ApplicationName' does not exist, so -ConnectorGroupName is required to create it. No changes were made." }

        $ConnectorGroup = Resolve-ConnectorGroup -Name $ConnectorGroupName -GraphBaseUri $GraphBeta -AllowNoActiveConnector:$SkipConnectorCheck

    }

    If (-not $IsNewApp) {

        $AppObjectId = $ExistingApps[0].id
        Write-Verbose "Using existing application '$ApplicationName' ($AppObjectId)."

        # Never convert an application that is published some other way, such as a Quick Access or web app
        $Publishing = (Invoke-MgGraphRequest -Method GET -Uri "$GraphBeta/applications/$($AppObjectId)?`$select=onPremisesPublishing" -ErrorAction Stop).onPremisesPublishing

        If ($Publishing.applicationType -and $Publishing.applicationType -ne 'nonwebapp') {

            Throw "The existing application '$ApplicationName' has application type '$($Publishing.applicationType)', not a Global Secure Access enterprise app. No changes were made."

        }

        $NeedsPublishing = -not ($Publishing.applicationType -eq 'nonwebapp' -and $Publishing.isAccessibleViaZTNAClient)

        # Never move an existing application to another connector group. A missing connector group returns 404
        Try {

            $CurrentGroup = Invoke-MgGraphRequest -Method GET -Uri "$GraphBeta/applications/$AppObjectId/connectorGroup" -ErrorAction Stop

        }

        Catch {

            $CurrentGroup = $null

        }

        If ($CurrentGroup.id) {

            $BoundGroupName = If ($CurrentGroup.name) { $CurrentGroup.name } Else { $CurrentGroup.id }

            If ($ConnectorGroupName -and $ConnectorGroupName -ne $BoundGroupName) {

                Write-Warning "-ConnectorGroupName is ignored with -UpdateExisting. The application stays bound to connector group '$BoundGroupName'. Change the connector group in the Entra admin center if needed."

            }

        }

        # An earlier run may have stopped before binding a connector group. Binding one is not a move
        ElseIf ($ConnectorGroupName) {

            Write-Warning "The application has no connector group. It will be bound to '$ConnectorGroupName'."
            $ConnectorGroup = Resolve-ConnectorGroup -Name $ConnectorGroupName -GraphBaseUri $GraphBeta -AllowNoActiveConnector:$SkipConnectorCheck

        }

        Else {

            Write-Warning 'The application has no connector group. Bind one in the Entra admin center, or rerun with -ConnectorGroupName.'

        }

        $SpFilter = [uri]::EscapeDataString("appId eq '$($ExistingApps[0].appId)'")
        $SpObjectId = (@(Get-GraphCollection -Uri "$GraphBeta/servicePrincipals?`$filter=$SpFilter&`$select=id") | Select-Object -First 1).id

        If (-not $SpObjectId) { Throw "The existing application '$ApplicationName' has no service principal (enterprise application)." }

    }

    ElseIf ($PSCmdlet.ShouldProcess($ApplicationName, 'Create Global Secure Access enterprise application')) {

        $InstantiateRequest = @{

            Method      = 'POST'
            Uri         = "$GraphBeta/applicationTemplates/$CustomAppTemplateId/instantiate"
            Body        = @{ displayName = $ApplicationName }
            ErrorAction = 'Stop'

        }

        $NewApp = Invoke-MgGraphRequest @InstantiateRequest
        $AppCreated = $true

        # The beta endpoint returns objectId; v1.0 returns id
        $AppObjectId = If ($NewApp.application.objectId) { $NewApp.application.objectId } Else { $NewApp.application.id }
        $SpObjectId = If ($NewApp.servicePrincipal.objectId) { $NewApp.servicePrincipal.objectId } Else { $NewApp.servicePrincipal.id }

        If (-not $AppObjectId -or -not $SpObjectId) { Throw 'The application was created, but Graph did not return its object IDs. Find it in the Entra admin center and rerun with -UpdateExisting.' }

        Write-Verbose "Created application '$ApplicationName' ($AppObjectId), service principal $SpObjectId."

    }

    # Make it a Private Access (non-web) application
    If ($NeedsPublishing -and $PSCmdlet.ShouldProcess($ApplicationName, 'Enable as a Private Access application')) {

        $PublishingRequest = @{

            Method = 'PATCH'
            Uri    = "$GraphBeta/applications/$AppObjectId"
            Body   = @{

                onPremisesPublishing = @{

                    applicationType           = 'nonwebapp'
                    isAccessibleViaZTNAClient = $true

                }

            }

        }

        Invoke-GraphRequestWithRetry -Request $PublishingRequest | Out-Null
        Write-Verbose 'Enabled the application for Private Access.'

    }

    # Bind the connector group (new applications, or existing ones with no group)
    If ($ConnectorGroup -and $PSCmdlet.ShouldProcess($ApplicationName, "Bind connector group '$($ConnectorGroup.name)'")) {

        $ConnectorGroupRequest = @{

            Method = 'PUT'
            Uri    = "$GraphBeta/applications/$AppObjectId/connectorGroup/`$ref"
            Body   = @{ '@odata.id' = "$GraphBeta/onPremisesPublishingProfiles/applicationproxy/connectorGroups/$($ConnectorGroup.id)" }

        }

        Invoke-GraphRequestWithRetry -Request $ConnectorGroupRequest | Out-Null
        $BoundGroupName = $ConnectorGroup.name
        Write-Verbose "Bound connector group '$($ConnectorGroup.name)'."

    }

    ElseIf ($ConnectorGroup) {

        $BoundGroupName = "$($ConnectorGroup.name) (not bound, -WhatIf)"

    }

    # Hide the application from users and require assignment. It is an infrastructure service
    # Existing applications keep an administrator's changes unless -ResetAppSettings is used
    $SpChanges = @{}

    If ($SpObjectId) {

        $SpRequest = @{

            Method = 'GET'
            Uri    = "$GraphBeta/servicePrincipals/$($SpObjectId)?`$select=tags,appRoleAssignmentRequired"

        }

        $Sp = Invoke-GraphRequestWithRetry -Request $SpRequest
        $Tags = @($Sp.tags | Where-Object { $_ })

        # PATCH replaces the whole tags list, so keep the tags the template set
        If ($Tags -notcontains 'HideApp') { $SpChanges['tags'] = @($Tags + 'HideApp') }
        If (-not $Sp.appRoleAssignmentRequired) { $SpChanges['appRoleAssignmentRequired'] = $true }

    }

    If (-not $IsNewApp -and $SpChanges.Count -gt 0 -and -not $ResetAppSettings) {

        If ($SpChanges.ContainsKey('tags')) { Write-Warning "'Visible to users' is Yes on '$ApplicationName'. It was not changed." }
        If ($SpChanges.ContainsKey('appRoleAssignmentRequired')) { Write-Warning "'Assignment required' is No on '$ApplicationName'. It was not changed." }

        Write-Warning 'Use -ResetAppSettings to hide the application from users and require assignment again.'

    }

    # A new application, or an existing one with -ResetAppSettings. With -WhatIf, a new application has no service principal yet
    ElseIf ($SpChanges.Count -gt 0 -or ($IsNewApp -and -not $SpObjectId)) {

        $HideAction = If ($IsNewApp) { 'Hide from users and require assignment' } Else { 'Restore hidden from users and assignment required settings' }

        If ($PSCmdlet.ShouldProcess($ApplicationName, $HideAction)) {

            $HideRequest = @{

                Method = 'PATCH'
                Uri    = "$GraphBeta/servicePrincipals/$SpObjectId"
                Body   = $SpChanges

            }

            Invoke-GraphRequestWithRetry -Request $HideRequest | Out-Null
            Write-Verbose 'The application is hidden from users and requires assignment.'

        }

    }

    #EndRegion

    #Region Segments

    $SegmentsUri = "$GraphBeta/applications/$AppObjectId/onPremisesPublishing/segmentsConfiguration/microsoft.graph.ipSegmentConfiguration/applicationSegments"

    # Read the existing segments, keyed by host and type
    $ExistingSegments = @()

    If ($AppObjectId -and -not $AppCreated) {

        $ExistingSegments = @(Get-GraphCollection -Uri $SegmentsUri)

    }

    # Build the segments to publish: FQDN and IPv4 address, TCP and UDP
    $Segments = ForEach ($Dc in $DcList.Values) {

        # Graph documents 'ipAddress', but the service only accepts 'ip' (the same value the Entra Beta module sends)
        ForEach ($Target in @(@{ Host = $Dc.HostName; Type = 'fqdn' }, @{ Host = $Dc.IPv4Address; Type = 'ip' })) {

            ForEach ($Protocol in $PortMap.Keys) {

                [PSCustomObject]@{

                    DomainController = $Dc.HostName
                    DestinationHost  = $Target.Host.ToLower()
                    DestinationType  = $Target.Type
                    Protocol         = $Protocol
                    Ports            = $PortMap[$Protocol]
                    Status           = 'Pending'
                    Message          = $null

                }

            }

        }

    }

    $MatchedExisting = [System.Collections.Generic.HashSet[string]]::new()
    $Index = 0

    ForEach ($Segment in $Segments) {

        $Index++
        $ProgressParams = @{

            Activity        = "Publishing domain controllers to '$ApplicationName'"
            Status          = "$($Segment.DestinationHost) ($($Segment.Protocol.ToUpper())), $Index of $(@($Segments).Count)"
            PercentComplete = [int](($Index - 1) / @($Segments).Count * 100)

        }

        Write-Progress @ProgressParams

        # Compare with segments already on the application
        # Treat 'ip' and 'ipAddress' as the same type, since Graph may return either
        $SameHost = @($ExistingSegments | Where-Object { $_.destinationHost -eq $Segment.DestinationHost -and ("$($_.destinationType)" -replace '^ipAddress$', 'ip') -eq $Segment.DestinationType -and (("$($_.protocol)" -split ',') -contains $Segment.Protocol) })

        If ($SameHost.Count -gt 0) {

            ForEach ($Existing in $SameHost) { [void]$MatchedExisting.Add($Existing.id) }

            $Exact = $SameHost | Where-Object { $_.protocol -eq $Segment.Protocol -and (Get-PortKey -Port $_.ports) -eq (Get-PortKey -Port $Segment.Ports) }

            If ($Exact) {

                $Segment.Status = 'Exists'

            }

            Else {

                $Segment.Status = 'Differs'
                $Segment.Message = "An existing $($SameHost[0].protocol) segment for this host has ports $(Get-PortKey -Port $SameHost[0].ports). It was not changed."
                Write-Warning "$($Segment.DestinationHost) ($($Segment.Protocol.ToUpper())): $($Segment.Message)"

            }

            Continue

        }

        If (-not $PSCmdlet.ShouldProcess($ApplicationName, "Add $($Segment.Protocol.ToUpper()) segment $($Segment.DestinationHost) ($($Segment.DestinationType)), ports $($Segment.Ports -join ', ')")) {

            $Segment.Status = 'WhatIf'
            Continue

        }

        $SegmentRequest = @{

            Method = 'POST'
            Uri    = $SegmentsUri
            Body   = @{

                destinationHost = $Segment.DestinationHost
                destinationType = $Segment.DestinationType
                protocol        = $Segment.Protocol
                ports           = $Segment.Ports

            }

        }

        # Record failures and keep going, so one conflict doesn't stop the run
        Try {

            Invoke-GraphRequestWithRetry -Request $SegmentRequest | Out-Null
            $Segment.Status = 'Created'

        }

        Catch {

            $Segment.Status = 'Failed'
            $Segment.Message = Get-GraphErrorMessage -ErrorRecord $_
            Write-Warning "Failed to add $($Segment.Protocol.ToUpper()) segment $($Segment.DestinationHost): $($Segment.Message)"

        }

    }

    Write-Progress -Activity "Publishing domain controllers to '$ApplicationName'" -Completed

    # Report segments on the application that this run did not cover. Nothing is deleted
    $OtherSegments = @($ExistingSegments | Where-Object { -not $MatchedExisting.Contains($_.id) })

    If ($OtherSegments.Count -gt 0) {

        $OtherList = ($OtherSegments | ForEach-Object { "$($_.destinationHost) ($($_.protocol))" } | Sort-Object -Unique) -join ', '
        Write-Information "The application has $($OtherSegments.Count) segment(s) not part of this run. They were not changed: $OtherList" -InformationAction Continue

    }

    #EndRegion

    #Region Summary

    $FailedCount = @($Segments | Where-Object { $_.Status -eq 'Failed' }).Count

    Write-Information '' -InformationAction Continue
    Write-Information "Application:        $ApplicationName" -InformationAction Continue
    Write-Information "Application ID:     $(If ($AppObjectId) { $AppObjectId } Else { '(not created, -WhatIf)' })" -InformationAction Continue
    Write-Information "Service principal:  $(If ($SpObjectId) { $SpObjectId } Else { '(not created, -WhatIf)' })" -InformationAction Continue
    Write-Information "Connector group:    $BoundGroupName" -InformationAction Continue
    Write-Information '' -InformationAction Continue
    # A dry run has no next steps beyond running it for real
    If ($WhatIfPreference) {

        $WhatIfAction = If ($IsNewApp) { 'create the application' } Else { 'apply these changes' }
        Write-Information "Run without -WhatIf to $WhatIfAction." -InformationAction Continue

    }

    Else {

        Write-Information 'Next steps:' -InformationAction Continue
        Write-Information ' - The application is NOT assigned to anyone. Review it in the Entra admin center (Global Secure Access > Applications > Enterprise applications), then assign synchronized users or groups if approved.' -InformationAction Continue
        Write-Information ' - Confirm Private DNS is enabled in Quick Access with the forest''s DNS suffixes.' -InformationAction Continue

    }

    If ($AllDomainControllers) {

        Write-Warning 'This application includes every domain controller in the forest. Before assigning the application, delete the segments for domain controllers outside the AD site where the Private Access connectors are installed. The Site column below identifies each domain controller''s site.'

    }

    If ($FailedCount -gt 0) {

        Write-Warning "$FailedCount segment(s) failed. Fix the cause shown above, then rerun the script with -UpdateExisting to add the missing segments."
        $ExitCode = 1

    }

    # One summary row per domain controller
    ForEach ($Dc in $DcList.Values) {

        $DcSegments = @($Segments | Where-Object { $_.DomainController -eq $Dc.HostName })

        [PSCustomObject]@{

            DomainController = $Dc.HostName
            Domain           = $Dc.Domain
            Site             = $Dc.Site
            IPv4Address      = $Dc.IPv4Address
            Created          = @($DcSegments | Where-Object { $_.Status -eq 'Created' }).Count
            Existing         = @($DcSegments | Where-Object { $_.Status -eq 'Exists' }).Count
            Differs          = @($DcSegments | Where-Object { $_.Status -eq 'Differs' }).Count
            Failed           = @($DcSegments | Where-Object { $_.Status -eq 'Failed' }).Count
            WhatIf           = @($DcSegments | Where-Object { $_.Status -eq 'WhatIf' }).Count

        }

    }

    #EndRegion

}

Catch {

    # Point to the recovery path when the application was created but setup did not finish
    If ($AppCreated) {

        Write-Warning "The application '$ApplicationName' was created but setup did not finish. Fix the cause, then rerun the script with -UpdateExisting."

    }

    # Record the error in the transcript before logging stops
    $ErrorActionPreference = 'Continue'
    Write-Error -ErrorRecord $_
    $ExitCode = 1

}

Finally {

    # Stop-Transcript supports -WhatIf in PowerShell 7 but not in Windows PowerShell 5.1
    $StopTranscriptParams = @{}

    If ((Get-Command -Name Stop-Transcript).Parameters.ContainsKey('WhatIf')) {

        $StopTranscriptParams = @{ WhatIf = $false; Confirm = $false }

    }

    Stop-Transcript @StopTranscriptParams | Out-Null

}

If ($ExitCode -ne 0) {

    Exit $ExitCode

}
