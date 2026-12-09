#requires -Version 5.1
<#
.SYNOPSIS
    Review a CSV and create new users in on-premises Active Directory.
.DESCRIPTION
    Run on Windows with the ActiveDirectory PowerShell module (RSAT) and use
    your delegated AD account. The GUI uses the current Windows credentials.

    Use Download CSV Template to save a blank CSV with the supported headers.
    CSV headers: FirstName,LastName,Username,Department,TargetOU
    Example: Harold,Clyde,hclyde,IT,"OU=New Hires,DC=example,DC=com"
    Username, Department and TargetOU are optional. Blank usernames stay
    blank until you click Generate Usernames. The tool uses the first letter
    of the first name, up to the last four letters of the surname and a
    random available suffix from 001 through 999 (for example, hlyde023).
    Edit a username in the preview, or clear it and click Generate Usernames again.
    A blank TargetOU uses the GUI's
    default OU. Open the Default OU dropdown to load available OUs, or use
    Load OUs to refresh the list. Both OU dropdowns show paths such as
    example.com/Homelab/Users/IT/. You can also paste an OU distinguished name.
    Double-click First name, Last name, Username or Department to edit a
    preview row. Use the Target OU dropdown to change its destination.
    Drag the Target OU header edge to resize it, or hover over a cell to see
    the full OU path.
    Validate again after editing. Preview edits stay in this session and
    are included in Export Results. The imported CSV remains untouched.
    Choose (Use default OU) to make that row follow the batch default.
    The sign-in name is Username@<AD domain DNS name>.
    Use Check all or Uncheck all to change the Create checkboxes before or
    after validation. Validate checks the entire batch. Create Accounts
    processes checked rows that passed validation.
    Clear Preview discards the current rows and edits so you can import again.
    Use the batch filter to review checked or pending rows. Apply OU to checked
    sets the destination for every checked, editable row in the batch.
    Review the grouped creation plan before confirming. Export Audit saves
    session outcomes and failure stages without temporary passwords.

    Use Disabled Accounts to review disabled AD users by OU or container
    and export the selected scope as a CSV.

    By default, new accounts are enabled after a unique random temporary
    password is set. Users must change it at first sign-in. Initials mode
    uses uppercase initials followed by passwordpassword1. The enable checkbox
    controls activation for either password mode.
    View Passwords shows temporary passwords for the current preview batch.
    Clearing the preview, importing a new CSV, or closing the GUI clears
    the list. CSV result and audit exports omit temporary passwords.
.EXAMPLE
    powershell.exe -NoProfile -STA -File .\AD-Onboarding.ps1
.EXAMPLE
    Double-click AD-Onboarding.bat to launch with a hidden PowerShell console.
#>
#region 01 | Script parameters and error handling
[CmdletBinding()]
param(
    [switch]$SelfTest,
    [switch]$HiddenLauncher
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-DirectoryAccessDenied {
    param([System.Management.Automation.ErrorRecord]$ErrorRecord)

    if ($ErrorRecord.CategoryInfo.Category -eq [System.Management.Automation.ErrorCategory]::PermissionDenied) { return $true }
    if ($ErrorRecord.FullyQualifiedErrorId -match '^ActiveDirectoryServer:(?:5|8344)(?:,|$)') { return $true }
    # Win32 access denied and directory insufficient access rights, including HRESULT forms.
    $deniedCodes = @(5, 8344, -2147024891, -2147016552)
    for ($exception = $ErrorRecord.Exception; $null -ne $exception; $exception = $exception.InnerException) {
        if ($exception -is [UnauthorizedAccessException] -or $exception.HResult -in $deniedCodes) { return $true }
        if ($exception.GetType().Name -eq 'ADUnauthorizedAccessException') { return $true }
        foreach ($propertyName in @('NativeErrorCode', 'ErrorCode')) {
            $code = $exception.PSObject.Properties[$propertyName]
            if ($code -and $code.Value -in $deniedCodes) { return $true }
        }
        if ($exception.GetType().FullName -eq 'System.DirectoryServices.Protocols.DirectoryOperationException' -and
                $exception.Response -and [int]$exception.Response.ResultCode -eq 50) { return $true }
    }
    return $false
}
#endregion

#region 02 | CSV import
function Read-OnboardingCsv {
    param([string]$Path)

    Add-Type -AssemblyName Microsoft.VisualBasic
    $parser = New-Object Microsoft.VisualBasic.FileIO.TextFieldParser($Path)
    try {
        $parser.SetDelimiters(',')
        $parser.HasFieldsEnclosedInQuotes = $true
        $headers = @($parser.ReadFields() | ForEach-Object { $_.Trim() })
        if ($headers.Count -eq 0 -or @($headers | Select-Object -Unique).Count -ne $headers.Count) {
            throw 'The CSV must have non-duplicate column names.'
        }
        foreach ($required in @('FirstName', 'LastName')) {
            if ($required -notin $headers) { throw "Missing CSV header '$required'." }
        }
        $rowNumber = 1
        while (-not $parser.EndOfData) {
            $rowNumber++
            $fields = $parser.ReadFields()
            if ($fields.Count -ne $headers.Count) {
                throw "CSV record $rowNumber has $($fields.Count) fields. Expected $($headers.Count)."
            }
            $record = @{}
            for ($index = 0; $index -lt $headers.Count; $index++) {
                $record[$headers[$index]] = $fields[$index].Trim()
            }
            [pscustomobject]@{
                Number = $rowNumber
                FirstName = [string]$record['FirstName']
                LastName = [string]$record['LastName']
                Username = [string]$record['Username']
                GeneratedUsername = $false
                UsernameIssue = ''
                Department = [string]$record['Department']
                RequestedOU = [string]$record['TargetOU']
                OUOverride = $null
                TargetOU = ''
                SignIn = ''
                Include = $true
                Status = 'Pending'
                Detail = ''
                FailureStage = ''
                ErrorType = ''
                ReadAccessDenied = $false
                CreationAccessDenied = $false
            }
        }
    } finally {
        $parser.Dispose()
    }
}
#endregion

#region 03 | Username, password and LDAP formatting
function Get-UsernameStem {
    param([string]$FirstName, [string]$LastName)

    $first = $FirstName.Normalize([Text.NormalizationForm]::FormKD).ToLowerInvariant() -replace '[^a-z]', ''
    $last = $LastName.Normalize([Text.NormalizationForm]::FormKD).ToLowerInvariant() -replace '[^a-z]', ''
    if (-not $first -or -not $last) { return '' }
    return $first.Substring(0, 1) + $last.Substring([Math]::Max(0, $last.Length - 4))
}

function Get-AvailableUsername {
    param([string]$Stem, [hashtable]$Reserved, [hashtable]$DirectoryNames)

    $number = Get-Random -Minimum 1 -Maximum 1000
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $candidate = $Stem + $number.ToString('D3', $culture)
    if (-not $Reserved.ContainsKey($candidate) -and -not $DirectoryNames.ContainsKey($candidate)) {
        return $candidate
    }

    # After a collision, sample the remaining names so one free suffix is enough.
    $available = @(for ($number = 1; $number -le 999; $number++) {
        $candidate = $Stem + $number.ToString('D3', $culture)
        if (-not $Reserved.ContainsKey($candidate) -and -not $DirectoryNames.ContainsKey($candidate)) {
            $candidate
        }
    })
    if ($available.Count -eq 0) { return '' }
    return Get-Random -InputObject $available
}

function New-TemporaryPassword {
    param([string]$FirstName, [string]$LastName, [bool]$Random)

    if (-not $Random) {
        $first = [Globalization.StringInfo]::GetNextTextElement($FirstName)
        $last = [Globalization.StringInfo]::GetNextTextElement($LastName)
        return ($first + $last).ToUpperInvariant() + 'passwordpassword1'
    }
    $bytes = New-Object byte[] 18
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
        return 'Az7!' + [Convert]::ToBase64String($bytes)
    } finally {
        $rng.Dispose()
        [Array]::Clear($bytes, 0, $bytes.Length)
    }
}

function ConvertTo-LdapValue {
    param([string]$Value)
    return $Value.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29').Replace([string][char]0, '\00')
}
#endregion

#region 04 | Offline self-test
if ($SelfTest) {
    $denied = [System.Management.Automation.ErrorRecord]::new(
        [UnauthorizedAccessException]::new('Test denial'), 'TestDenied',
        [System.Management.Automation.ErrorCategory]::NotSpecified, $null)
    $unavailable = [System.Management.Automation.ErrorRecord]::new(
        [InvalidOperationException]::new('Test unavailable'), 'TestUnavailable',
        [System.Management.Automation.ErrorCategory]::ResourceUnavailable, $null)
    if (-not (Test-DirectoryAccessDenied $denied) -or (Test-DirectoryAccessDenied $unavailable)) {
        throw 'Directory access error classification test failed.'
    }
    if ((New-TemporaryPassword 'Harold' 'Clyde' $false) -cne 'HCpasswordpassword1') {
        throw 'Initials password test failed.'
    }
    $passwords = @(1..20 | ForEach-Object { New-TemporaryPassword 'Harold' 'Clyde' $true })
    if (@($passwords | Select-Object -Unique).Count -ne 20 -or $passwords[0].Length -ne 28) {
        throw 'Random password test failed.'
    }
    if ((ConvertTo-LdapValue 'a*(b)\c') -cne 'a\2a\28b\29\5cc') { throw 'LDAP filter escaping test failed.' }
    if ((Get-UsernameStem 'Harold' 'Clyde') -cne 'hlyde' -or (Get-UsernameStem 'Éva' 'Li') -cne 'eli') {
        throw 'Username stem test failed.'
    }
    $generatedNames = @(1..12 | ForEach-Object { Get-AvailableUsername 'hlyde' @{} @{} })
    if (($generatedNames -cnotmatch '^hlyde(?!000)[0-9]{3}$').Count -or
            @($generatedNames | Select-Object -Unique).Count -lt 2) {
        throw 'Random username suffix test failed.'
    }
    $reservedNames = @{}
    $directoryNames = @{}
    for ($number = 1; $number -le 999; $number++) {
        if ($number -eq 23) { continue }
        $candidate = 'hlyde{0:D3}' -f $number
        if ($number -le 500) { $reservedNames[$candidate] = $true }
        else { $directoryNames[$candidate] = $true }
    }
    if ((Get-AvailableUsername 'hlyde' $reservedNames $directoryNames) -cne 'hlyde023') {
        throw 'Username collision test failed.'
    }
    $directoryNames['hlyde023'] = $true
    if ((Get-AvailableUsername 'hlyde' $reservedNames $directoryNames) -cne '') {
        throw 'Username suffix exhaustion test failed.'
    }
    Write-Output 'Self-test passed. No AD connection was used.'
    return
}
#endregion

#region 05 | Active Directory connection and preview validation
function Get-OnboardingDomain {
    Import-Module ActiveDirectory -ErrorAction Stop
    $domain = Get-ADDomain -Current LocalComputer -ErrorAction Stop
    # Pin validation and writes to the same writable DC.
    return Get-ADDomain -Server $domain.PDCEmulator -ErrorAction Stop
}

function Get-OUUserCreationAccess {
    param([string]$DistinguishedName, $Domain)

    try {
        $ou = Get-ADObject -Identity $DistinguishedName -Server $Domain.PDCEmulator `
            -Properties allowedChildClassesEffective -ErrorAction Stop
        $effective = $ou.PSObject.Properties['allowedChildClassesEffective']
        # AD can omit an empty or unreadable constructed attribute.
        $classes = if ($effective) { @($effective.Value | Where-Object { $_ }) }
        if (-not $classes) { return 'Unconfirmed' }
        if ($classes -contains 'user' -or $classes -contains '1.2.840.113556.1.5.9') { return 'Allowed' }
        return 'Denied'
    } catch {
        return 'Unconfirmed'
    }
}

function Test-ExistingIdentity {
    param($Row, $Domain)
    $sam = ConvertTo-LdapValue $Row.Username
    $upn = ConvertTo-LdapValue $Row.SignIn
    $filter = "(|(sAMAccountName=$sam)(userPrincipalName=$upn))"
    return [bool](Get-ADObject -LDAPFilter $filter -SearchBase $Domain.DistinguishedName -ResultSetSize 1 -Server $Domain.PDCEmulator -ErrorAction Stop)
}

function Get-DirectoryUsernames {
    param([string]$Stem, $Domain)

    $prefix = ConvertTo-LdapValue $Stem
    $suffix = '@' + $Domain.DNSRoot
    $escapedSuffix = ConvertTo-LdapValue $suffix
    $filter = "(|(sAMAccountName=$prefix*)(userPrincipalName=$prefix*$escapedSuffix))"
    $names = @{}
    $objects = Get-ADObject -LDAPFilter $filter -SearchBase $Domain.DistinguishedName `
        -Server $Domain.PDCEmulator -Properties sAMAccountName, userPrincipalName -ErrorAction Stop
    foreach ($object in $objects) {
        $sam = $object.PSObject.Properties['sAMAccountName']
        $upn = $object.PSObject.Properties['userPrincipalName']
        if ($sam -and $sam.Value) { $names[[string]$sam.Value] = $true }
        $upnText = if ($upn) { [string]$upn.Value } else { '' }
        if ($upnText.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase)) {
            $names[$upnText.Substring(0, $upnText.Length - $suffix.Length)] = $true
        }
    }
    return $names
}

function Set-GeneratedUsernames {
    param([object[]]$Rows, $Domain)

    $reserved = @{}
    foreach ($row in $Rows) {
        if ($row.Username) {
            $reserved[$row.Username] = $true
        }
    }
    $directoryCache = @{}
    $generatedCount = 0
    foreach ($row in $Rows) {
        if ($row.Username -or $row.Status -like 'Created (*)') { continue }
        $row.UsernameIssue = ''
        if (-not $row.FirstName -or -not $row.LastName) { continue }
        $stem = Get-UsernameStem $row.FirstName $row.LastName
        if (-not $stem) {
            $row.UsernameIssue = 'Enter a username manually for this name.'
            continue
        }
        if (-not $directoryCache.ContainsKey($stem)) {
            $directoryCache[$stem] = Get-DirectoryUsernames $stem $Domain
        }
        $row.Username = Get-AvailableUsername $stem $reserved $directoryCache[$stem]
        if ($row.Username) {
            $reserved[$row.Username] = $true
            $row.GeneratedUsername = $true
            $generatedCount++
        }
        else { $row.UsernameIssue = 'All suffixes from 001 to 999 are taken. Enter a username manually.' }
    }
    return $generatedCount
}

function Get-RequestedTargetOU {
    param($Row, [string]$DefaultOU)

    if ($null -ne $Row.OUOverride) {
        if ($Row.OUOverride) { return $Row.OUOverride }
        return $DefaultOU
    }
    if ($Row.RequestedOU) { return $Row.RequestedOU }
    return $DefaultOU
}

function Set-PreviewStatus {
    param($Row, $Domain, [string]$DefaultOU, [hashtable]$Counts, [hashtable]$OUCache)

    $Row.ReadAccessDenied = $false
    $Row.Status = 'Needs attention'
    $Row.Detail = ''
    $Row.SignIn = ''
    $Row.TargetOU = Get-RequestedTargetOU $Row $DefaultOU
    if (-not $Row.FirstName -or -not $Row.LastName) {
        $Row.Detail = 'First name and last name are required.'
        return
    }
    if (-not $Row.Username) {
        $Row.Detail = if ($Row.UsernameIssue) { $Row.UsernameIssue } else { 'Enter a username or click Generate Usernames.' }
        return
    }
    if ($Row.Username -notmatch '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,19}$') {
        $Row.Detail = 'Use 1–20 letters, digits, dots, underscores or hyphens. Start with a letter or digit.'
        return
    }
    if ($Counts[$Row.Username] -gt 1) {
        $Row.Detail = 'Duplicate username in this batch.'
        return
    }
    if (-not $Row.TargetOU) {
        $Row.Detail = 'Choose a Target OU, enter a default OU or supply TargetOU in the CSV.'
        return
    }
    $Row.SignIn = "$($Row.Username)@$($Domain.DNSRoot)"
    try {
        if (-not $OUCache.ContainsKey($Row.TargetOU)) {
            $ou = Get-ADOrganizationalUnit -Identity $Row.TargetOU -Server $Domain.PDCEmulator -ErrorAction Stop
            if (-not $ou.DistinguishedName.EndsWith(',' + $Domain.DistinguishedName, [StringComparison]::OrdinalIgnoreCase)) {
                throw 'The target OU is outside the selected domain.'
            }
            $OUCache[$Row.TargetOU] = $ou.DistinguishedName
        }
        $Row.TargetOU = $OUCache[$Row.TargetOU]
        if (Test-ExistingIdentity $Row $Domain) {
            $Row.Status = 'Already exists'
            $Row.Detail = if ($Row.GeneratedUsername) {
                'Username is taken. Clear it, then click Generate Usernames again.'
            } else { 'A matching username or sign-in name exists in this domain.' }
            return
        }
        $Row.Status = 'Ready'
        $Row.Detail = ''
    } catch {
        $Row.ReadAccessDenied = Test-DirectoryAccessDenied $_
        $Row.Detail = $_.Exception.Message
    }
}

#endregion

#region 06 | Active Directory account creation
function Invoke-AccountCreation {
    param($Row, $Domain, [bool]$Random, [bool]$Enable)

    $objectGuid = $null
    $secret = $null
    $temporaryPassword = $null
    $stage = 'Check account identity'
    $Row.FailureStage = ''
    $Row.ErrorType = ''
    $Row.CreationAccessDenied = $false
    try {
        if (Test-ExistingIdentity $Row $Domain) {
            $Row.Status = 'Already exists'
            $Row.Detail = if ($Row.GeneratedUsername) {
                'Username was taken after validation. Clear it, then click Generate Usernames again.'
            } else { 'Account detected during the final check. Skipped.' }
            return
        }

        $fullName = "$($Row.FirstName) $($Row.LastName)"
        $stage = 'Check name in target OU'
        $objectName = $fullName
        $escapedName = ConvertTo-LdapValue $fullName
        $sameName = Get-ADObject -LDAPFilter "(name=$escapedName)" -SearchBase $Row.TargetOU `
            -SearchScope OneLevel -ResultSetSize 1 -Server $Domain.PDCEmulator -ErrorAction Stop
        if ($sameName) {
            $nameSuffix = " - $($Row.Username)"
            $nameLength = [Math]::Min($fullName.Length, 64 - $nameSuffix.Length)
            if ([char]::IsHighSurrogate($fullName[$nameLength - 1])) { $nameLength-- }
            $objectName = $fullName.Substring(0, $nameLength).TrimEnd() + $nameSuffix
        }

        # Create a disabled object first. Follow-up writes target only its returned GUID.
        $parameters = @{
            Name = $objectName
            DisplayName = $fullName
            GivenName = $Row.FirstName
            Surname = $Row.LastName
            SamAccountName = $Row.Username
            UserPrincipalName = $Row.SignIn
            Path = $Row.TargetOU
            Server = $Domain.PDCEmulator
            Enabled = $false
            PassThru = $true
            ErrorAction = 'Stop'
        }
        if ($Row.Department) { $parameters.Department = $Row.Department }
        $stage = 'Create AD user'
        $user = New-ADUser @parameters
        $objectGuid = [guid]$user.ObjectGUID
        if ($objectGuid -eq [guid]::Empty) { throw 'AD did not return the new account GUID.' }

        $stage = 'Set temporary password'
        $temporaryPassword = New-TemporaryPassword $Row.FirstName $Row.LastName $Random
        $secret = ConvertTo-SecureString -String $temporaryPassword -AsPlainText -Force
        Set-ADAccountPassword -Identity $objectGuid -Reset -NewPassword $secret -Server $Domain.PDCEmulator -ErrorAction Stop
        $stage = 'Require password change at first sign-in'
        Set-ADUser -Identity $objectGuid -ChangePasswordAtLogon $true -Server $Domain.PDCEmulator -ErrorAction Stop
        if ($Enable) {
            $stage = 'Enable account'
            Enable-ADAccount -Identity $objectGuid -Server $Domain.PDCEmulator -ErrorAction Stop
            $Row.Status = 'Created (enabled)'
        } else {
            $Row.Status = 'Created (disabled)'
        }
        $Row.Detail = "Password change required at first sign-in. Object GUID $objectGuid"
        [pscustomobject]@{ Username = $Row.SignIn; Password = $temporaryPassword }
    } catch {
        $Row.CreationAccessDenied = Test-DirectoryAccessDenied $_
        $Row.FailureStage = $stage
        $Row.ErrorType = $_.Exception.GetType().Name
        if ($objectGuid -and $objectGuid -ne [guid]::Empty) {
            $Row.Status = 'Created (setup incomplete)'
            $Row.Detail = "Inspect the new account before retrying. Object GUID $objectGuid. $($_.Exception.Message)"
        } else {
            $Row.Status = 'Create failed'
            $Row.Detail = $_.Exception.Message
        }
    } finally {
        if ($secret) { $secret.Dispose() }
        $temporaryPassword = $null
    }
}

#endregion

#region 07 | WPF startup and session state
if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    throw 'Launch Directory Desk with AD-Onboarding.bat or Windows PowerShell in STA mode.'
}
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Data

if ($HiddenLauncher) {
    try {
        if (-not ('DirectoryDeskTaskbarIdentity' -as [type])) {
            Add-Type -TypeDefinition @"
using System.Runtime.InteropServices;

public static class DirectoryDeskTaskbarIdentity {
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int SetCurrentProcessExplicitAppUserModelID(string appId);
}
"@
        }
        $result = [DirectoryDeskTaskbarIdentity]::SetCurrentProcessExplicitAppUserModelID('Whitepumpkin24.DirectoryDesk')
        [Runtime.InteropServices.Marshal]::ThrowExceptionForHR($result)
    } catch {
        Write-Warning "Directory Desk taskbar identity could not be set: $($_.Exception.Message)"
    }
}

$deskIcon = $null
$iconPath = Join-Path $PSScriptRoot 'DirectoryDesk.ico'
if (Test-Path -LiteralPath $iconPath -PathType Leaf) {
    try {
        $deskIcon = [Windows.Media.Imaging.BitmapFrame]::Create(
            [uri]::new($iconPath),
            [Windows.Media.Imaging.BitmapCreateOptions]::None,
            [Windows.Media.Imaging.BitmapCacheOption]::OnLoad
        )
    } catch {
        Write-Warning "Directory Desk icon could not be loaded: $($_.Exception.Message)"
    }
}

$script:rows = @()
$script:domain = $null
$script:validated = $false
$script:directoryAccess = 'Checking'
$script:directoryAccessDetail = ''
$script:ouCreationAccess = @{}
$script:loadingOUs = $false
$script:ouListLoaded = $false
$script:ouPathsByDN = @{}
$script:ouDNsByPath = @{}
$script:passwords = New-Object 'System.Collections.Generic.List[object]'
$script:auditRows = New-Object 'System.Collections.Generic.List[object]'
$operator = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$useDefaultOU = '(Use default OU)'
$editablePreviewFields = @('FirstName', 'LastName', 'Username', 'Department')
#endregion

#region 08 | Theme and shared dialogs
$themeXaml = @'
<ResourceDictionary xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">
    <SolidColorBrush x:Key="Canvas" Color="#F6F3ED"/>
    <SolidColorBrush x:Key="Surface" Color="#FFFDF8"/>
    <SolidColorBrush x:Key="Text" Color="#202A24"/>
    <SolidColorBrush x:Key="Muted" Color="#4E5951"/>
    <SolidColorBrush x:Key="Line" Color="#DCDACF"/>
    <SolidColorBrush x:Key="Accent" Color="#185841"/>
    <SolidColorBrush x:Key="OnAccent" Color="#FFFDF8"/>
    <SolidColorBrush x:Key="Hover" Color="#DAECE0"/>
    <SolidColorBrush x:Key="Header" Color="#E5E9DE"/>
    <SolidColorBrush x:Key="Alternate" Color="#FAF7F1"/>
    <SolidColorBrush x:Key="Disabled" Color="#E6E4DC"/>
    <SolidColorBrush x:Key="CautionBackground" Color="#FFF1D4"/>
    <SolidColorBrush x:Key="CautionText" Color="#754608"/>
    <Style x:Key="DeskButton" TargetType="Button">
        <Setter Property="Padding" Value="12,7"/>
        <Setter Property="Margin" Value="0,0,7,6"/>
        <Setter Property="MinHeight" Value="33"/>
        <Setter Property="Foreground" Value="{DynamicResource Text}"/>
        <Setter Property="Background" Value="{DynamicResource Header}"/>
        <Setter Property="BorderBrush" Value="Transparent"/>
        <Setter Property="FontWeight" Value="SemiBold"/>
        <Setter Property="Template">
            <Setter.Value>
                <ControlTemplate TargetType="Button">
                    <Border x:Name="Face" CornerRadius="8" Background="{TemplateBinding Background}"
                            BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="2" Padding="{TemplateBinding Padding}">
                        <ContentPresenter RecognizesAccessKey="True" HorizontalAlignment="Center" VerticalAlignment="Center"/>
                    </Border>
                    <ControlTemplate.Triggers>
                        <Trigger Property="IsMouseOver" Value="True">
                            <Setter TargetName="Face" Property="Opacity" Value="0.82"/>
                        </Trigger>
                        <Trigger Property="IsPressed" Value="True">
                            <Setter TargetName="Face" Property="Opacity" Value="0.65"/>
                        </Trigger>
                        <Trigger Property="IsKeyboardFocused" Value="True">
                            <Setter TargetName="Face" Property="BorderBrush" Value="{Binding Foreground, RelativeSource={RelativeSource TemplatedParent}}"/>
                        </Trigger>
                        <Trigger Property="IsEnabled" Value="False">
                            <Setter TargetName="Face" Property="Background" Value="{DynamicResource Disabled}"/>
                            <Setter Property="Foreground" Value="{DynamicResource Muted}"/>
                        </Trigger>
                    </ControlTemplate.Triggers>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
        <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
    </Style>
    <Style x:Key="PrimaryButton" TargetType="Button" BasedOn="{StaticResource DeskButton}">
        <Setter Property="Background" Value="{DynamicResource Accent}"/>
        <Setter Property="Foreground" Value="{DynamicResource OnAccent}"/>
    </Style>
    <Style x:Key="DeskCheck" TargetType="CheckBox">
        <Setter Property="Foreground" Value="{DynamicResource Text}"/>
        <Setter Property="VerticalContentAlignment" Value="Center"/>
        <Setter Property="Template">
            <Setter.Value>
                <ControlTemplate TargetType="CheckBox">
                    <StackPanel Orientation="Horizontal" Background="Transparent">
                        <Border x:Name="Box" Width="16" Height="16" CornerRadius="4" BorderThickness="1"
                                BorderBrush="{DynamicResource Muted}" Background="{DynamicResource Surface}">
                            <Path x:Name="Tick" Visibility="Collapsed" Data="M 3,7 L 6,10 L 11,4"
                                  Stroke="{DynamicResource OnAccent}" StrokeThickness="1.6" StrokeStartLineCap="Round" StrokeEndLineCap="Round"/>
                        </Border>
                        <ContentPresenter x:Name="Label" Margin="7,0,0,0" VerticalAlignment="Center" RecognizesAccessKey="True"/>
                    </StackPanel>
                    <ControlTemplate.Triggers>
                        <Trigger Property="Content" Value="{x:Null}">
                            <Setter TargetName="Label" Property="Visibility" Value="Collapsed"/>
                        </Trigger>
                        <Trigger Property="IsChecked" Value="True">
                            <Setter TargetName="Box" Property="Background" Value="{DynamicResource Accent}"/>
                            <Setter TargetName="Box" Property="BorderBrush" Value="{DynamicResource Accent}"/>
                            <Setter TargetName="Tick" Property="Visibility" Value="Visible"/>
                        </Trigger>
                        <Trigger Property="IsKeyboardFocused" Value="True">
                            <Setter TargetName="Box" Property="BorderBrush" Value="{DynamicResource Text}"/>
                            <Setter TargetName="Box" Property="BorderThickness" Value="2"/>
                        </Trigger>
                        <Trigger Property="IsEnabled" Value="False">
                            <Setter TargetName="Box" Property="Opacity" Value="0.55"/>
                        </Trigger>
                    </ControlTemplate.Triggers>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>
    <Style x:Key="DeskCombo" TargetType="ComboBox">
        <Setter Property="MinHeight" Value="32"/>
        <Setter Property="Padding" Value="8,4"/>
        <Setter Property="Foreground" Value="{DynamicResource Text}"/>
        <Setter Property="Background" Value="{DynamicResource Surface}"/>
        <Setter Property="BorderBrush" Value="{DynamicResource Line}"/>
        <Setter Property="MaxDropDownHeight" Value="420"/>
        <Setter Property="Template">
            <Setter.Value>
                <ControlTemplate TargetType="ComboBox">
                    <Grid>
                        <Border x:Name="Frame" CornerRadius="7" BorderThickness="1"
                                Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"/>
                        <ToggleButton Focusable="False" ClickMode="Press"
                                      IsChecked="{Binding IsDropDownOpen, Mode=TwoWay, RelativeSource={RelativeSource TemplatedParent}}">
                            <ToggleButton.Template>
                                <ControlTemplate TargetType="ToggleButton">
                                    <Border Background="Transparent">
                                        <Path Data="M 1,1 L 5,5 L 9,1" Stroke="{DynamicResource Accent}"
                                              StrokeThickness="1.5" StrokeStartLineCap="Round" StrokeEndLineCap="Round"
                                              StrokeLineJoin="Round" HorizontalAlignment="Right" VerticalAlignment="Center"
                                              Margin="0,0,10,0"/>
                                    </Border>
                                </ControlTemplate>
                            </ToggleButton.Template>
                        </ToggleButton>
                        <ContentPresenter x:Name="Selection" Margin="9,3,27,3" VerticalAlignment="Center" IsHitTestVisible="False"
                                          Content="{TemplateBinding SelectionBoxItem}" ContentTemplate="{TemplateBinding SelectionBoxItemTemplate}"/>
                        <TextBox x:Name="PART_EditableTextBox" Visibility="Collapsed" Margin="7,2,26,2"
                                 VerticalContentAlignment="Center" BorderThickness="0" Background="Transparent"
                                 Foreground="{TemplateBinding Foreground}" IsReadOnly="{TemplateBinding IsReadOnly}"/>
                        <Popup x:Name="PART_Popup" IsOpen="{TemplateBinding IsDropDownOpen}" AllowsTransparency="True"
                               Placement="Bottom" Focusable="False">
                            <Border Margin="0,3,1,1" CornerRadius="7" BorderThickness="1" Padding="3"
                                    Background="{DynamicResource Surface}" BorderBrush="{DynamicResource Line}"
                                    MinWidth="{Binding ActualWidth, RelativeSource={RelativeSource TemplatedParent}}"
                                    MaxWidth="950" MaxHeight="{TemplateBinding MaxDropDownHeight}">
                                <ScrollViewer VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto">
                                    <ItemsPresenter KeyboardNavigation.DirectionalNavigation="Contained"/>
                                </ScrollViewer>
                            </Border>
                        </Popup>
                    </Grid>
                    <ControlTemplate.Triggers>
                        <Trigger Property="IsEditable" Value="True">
                            <Setter Property="IsTabStop" Value="False"/>
                            <Setter TargetName="Selection" Property="Visibility" Value="Collapsed"/>
                            <Setter TargetName="PART_EditableTextBox" Property="Visibility" Value="Visible"/>
                        </Trigger>
                        <Trigger Property="IsKeyboardFocusWithin" Value="True">
                            <Setter TargetName="Frame" Property="BorderBrush" Value="{DynamicResource Accent}"/>
                        </Trigger>
                        <Trigger Property="IsEnabled" Value="False">
                            <Setter TargetName="Frame" Property="Background" Value="{DynamicResource Disabled}"/>
                        </Trigger>
                    </ControlTemplate.Triggers>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
        <Setter Property="ItemContainerStyle">
            <Setter.Value>
                <Style TargetType="ComboBoxItem">
                    <Setter Property="Padding" Value="9,5"/>
                    <Setter Property="Foreground" Value="{DynamicResource Text}"/>
                    <Setter Property="ToolTip" Value="{Binding}"/>
                </Style>
            </Setter.Value>
        </Setter>
    </Style>
    <Style x:Key="Heading" TargetType="TextBlock">
        <Setter Property="FontSize" Value="23"/>
        <Setter Property="FontWeight" Value="SemiBold"/>
        <Setter Property="Foreground" Value="{DynamicResource Accent}"/>
    </Style>
    <Style x:Key="DeskGrid" TargetType="DataGrid">
        <Setter Property="Background" Value="{DynamicResource Surface}"/>
        <Setter Property="RowBackground" Value="{DynamicResource Surface}"/>
        <Setter Property="AlternatingRowBackground" Value="{DynamicResource Alternate}"/>
        <Setter Property="Foreground" Value="{DynamicResource Text}"/>
        <Setter Property="BorderBrush" Value="{DynamicResource Line}"/>
        <Setter Property="GridLinesVisibility" Value="Horizontal"/>
        <Setter Property="HorizontalGridLinesBrush" Value="{DynamicResource Line}"/>
        <Setter Property="MinRowHeight" Value="38"/>
        <Setter Property="HeadersVisibility" Value="Column"/>
        <Setter Property="AutoGenerateColumns" Value="False"/>
        <Setter Property="CanUserAddRows" Value="False"/>
        <Setter Property="CanUserDeleteRows" Value="False"/>
        <Setter Property="CanUserResizeColumns" Value="True"/>
        <Setter Property="ScrollViewer.HorizontalScrollBarVisibility" Value="Auto"/>
        <Setter Property="ScrollViewer.VerticalScrollBarVisibility" Value="Auto"/>
        <Setter Property="EnableRowVirtualization" Value="True"/>
        <Setter Property="ColumnHeaderStyle">
            <Setter.Value>
                <Style TargetType="DataGridColumnHeader">
                    <Setter Property="Padding" Value="9,9"/>
                    <Setter Property="Background" Value="{DynamicResource Header}"/>
                    <Setter Property="Foreground" Value="{DynamicResource Text}"/>
                    <Setter Property="FontWeight" Value="SemiBold"/>
                </Style>
            </Setter.Value>
        </Setter>
        <Setter Property="CellStyle">
            <Setter.Value>
                <Style TargetType="DataGridCell">
                    <Setter Property="Foreground" Value="{DynamicResource Text}"/>
                    <Setter Property="Padding" Value="7,4"/>
                    <Setter Property="VerticalContentAlignment" Value="Center"/>
                    <Style.Triggers>
                        <Trigger Property="IsSelected" Value="True">
                            <Setter Property="Background" Value="{DynamicResource Hover}"/>
                            <Setter Property="BorderBrush" Value="{DynamicResource Hover}"/>
                        </Trigger>
                    </Style.Triggers>
                </Style>
            </Setter.Value>
        </Setter>
    </Style>
</ResourceDictionary>
'@
$deskTheme = [Windows.Markup.XamlReader]::Parse($themeXaml)
if ([Windows.SystemParameters]::HighContrast) {
    $deskTheme['Canvas'] = [Windows.SystemColors]::WindowBrush
    $deskTheme['Surface'] = [Windows.SystemColors]::WindowBrush
    $deskTheme['Alternate'] = [Windows.SystemColors]::WindowBrush
    $deskTheme['Text'] = [Windows.SystemColors]::WindowTextBrush
    $deskTheme['Muted'] = [Windows.SystemColors]::WindowTextBrush
    $deskTheme['Line'] = [Windows.SystemColors]::WindowTextBrush
    $deskTheme['Accent'] = [Windows.SystemColors]::WindowTextBrush
    $deskTheme['OnAccent'] = [Windows.SystemColors]::WindowBrush
    $deskTheme['Header'] = [Windows.SystemColors]::ControlBrush
    $deskTheme['Disabled'] = [Windows.SystemColors]::ControlBrush
    $deskTheme['Hover'] = [Windows.SystemColors]::ControlBrush
    $deskTheme['CautionBackground'] = [Windows.SystemColors]::ControlBrush
    $deskTheme['CautionText'] = [Windows.SystemColors]::ControlTextBrush
}

function New-DeskWindow {
    param([string]$Xaml)

    $window = [Windows.Markup.XamlReader]::Parse($Xaml)
    $window.Resources.MergedDictionaries.Add($deskTheme)
    if ($deskIcon) { $window.Icon = $deskIcon }
    return $window
}

function New-DeskDialog {
    param([string]$Title, [double]$Width = 600, [double]$Height = 340)

    $dialog = New-DeskWindow @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        WindowStartupLocation="CenterOwner" ShowInTaskbar="False" MinWidth="380" MinHeight="230"
        Background="{DynamicResource Canvas}" Foreground="{DynamicResource Text}" FontFamily="Segoe UI" FontSize="13">
    <Grid Margin="20">
        <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
        <TextBlock x:Name="Heading" Style="{DynamicResource Heading}" Margin="0,0,0,14"/>
        <ContentControl x:Name="Body" Grid.Row="1" HorizontalContentAlignment="Stretch" VerticalContentAlignment="Stretch"/>
        <StackPanel x:Name="Actions" Grid.Row="2" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,12,0,0">
            <Button x:Name="Dismiss" Content="Close" IsCancel="True" Style="{DynamicResource DeskButton}"/>
        </StackPanel>
    </Grid>
</Window>
'@
    $dialog.Owner = $form
    $dialog.Title = $Title
    $dialog.Width = $Width
    $dialog.Height = $Height
    $dialog.FindName('Heading').Text = $Title
    return $dialog
}

function Show-AppMessage {
    param([string]$Title, [string]$Message)

    $dialog = New-DeskDialog $Title
    $messageBox = New-Object Windows.Controls.TextBox
    $messageBox.Text = $Message
    $messageBox.IsReadOnly = $true
    $messageBox.TextWrapping = 'Wrap'
    $messageBox.VerticalScrollBarVisibility = 'Auto'
    $messageBox.Padding = [Windows.Thickness]::new(12)
    $messageBox.BorderThickness = [Windows.Thickness]::new(0)
    $messageBox.SetResourceReference([Windows.Controls.Control]::BackgroundProperty, 'Surface')
    $messageBox.SetResourceReference([Windows.Controls.Control]::ForegroundProperty, 'Text')
    $dialog.FindName('Body').Content = $messageBox
    $dialog.FindName('Dismiss').Add_Loaded({ param($sender, $eventArgs) [void]$sender.Focus() })
    [void]$dialog.ShowDialog()
}

function Show-DirectoryAccessDenied {
    param([string]$Operation, [string]$Details)

    $message = "Windows account: $operator`r`n`r`nActive Directory denied permission to $Operation."
    $message += "`r`n`r`nAsk your AD administrator to check your delegated permissions for the domain or target OU."
    if ($Details) { $message += "`r`n`r`n$Details" }
    Show-AppMessage 'Active Directory access denied' $message
}

function Show-DirectoryReadError {
    param([string]$Title, [string]$Operation, [System.Management.Automation.ErrorRecord]$ErrorRecord)

    if (Test-DirectoryAccessDenied $ErrorRecord) {
        $status.Text = 'Active Directory access denied.'
        Show-DirectoryAccessDenied $Operation $ErrorRecord.Exception.Message
    } else {
        Show-AppMessage $Title "Windows account: $operator`r`n`r`nCould not $Operation.`r`n`r`n$($ErrorRecord.Exception.Message)"
    }
}

function Show-AboutDialog {
    $dialog = New-DeskDialog 'About Directory Desk' 650 520
    $panel = New-Object Windows.Controls.StackPanel
    $topics = [ordered]@{
        'Windows account' = $operator
        'Import and review' = 'Import a CSV and choose a target OU. Generate Usernames fills blank cells using a random available three-digit suffix. Use the batch filter and apply an OU to checked rows as needed. Validate, then review the grouped creation plan.'
        'Active Directory permissions' = 'Directory Desk uses your Windows account and the RSAT ActiveDirectory module. It needs AD read access and delegated rights in the destination OU to create users, set temporary passwords, require a password change, and enable accounts.'
        'Temporary passwords' = 'View Passwords shows temporary credentials for the current batch. Clearing the preview or importing a new CSV clears the list. Users must change their password at first sign-in.'
        'Audit' = 'Export Audit saves who ran each batch, when it ran, and the outcome for each row. Export it before closing Directory Desk if you need to keep it.'
    }
    foreach ($topic in $topics.Keys) {
        $card = New-Object Windows.Controls.Border
        $card.CornerRadius = [Windows.CornerRadius]::new(9)
        $card.Padding = [Windows.Thickness]::new(13)
        $card.Margin = [Windows.Thickness]::new(0, 0, 0, 8)
        $card.SetResourceReference([Windows.Controls.Border]::BackgroundProperty, 'Surface')
        $stack = New-Object Windows.Controls.StackPanel
        $heading = New-Object Windows.Controls.TextBlock
        $heading.Text = $topic
        $heading.FontWeight = 'SemiBold'
        $heading.Margin = [Windows.Thickness]::new(0, 0, 0, 4)
        $copy = New-Object Windows.Controls.TextBlock
        $copy.Text = $topics[$topic]
        $copy.TextWrapping = 'Wrap'
        [void]$stack.Children.Add($heading)
        [void]$stack.Children.Add($copy)
        $card.Child = $stack
        [void]$panel.Children.Add($card)
    }
    $scroll = New-Object Windows.Controls.ScrollViewer
    $scroll.VerticalScrollBarVisibility = 'Auto'
    $scroll.Content = $panel
    $dialog.FindName('Body').Content = $scroll
    [void]$dialog.ShowDialog()
}
#endregion

#region 09 | Main WPF window
$form = New-DeskWindow @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Directory Desk" WindowStartupLocation="CenterScreen" Width="1260" Height="740" MinWidth="900" MinHeight="500"
        FontFamily="Segoe UI" FontSize="13" Background="{DynamicResource Canvas}" Foreground="{DynamicResource Text}">
    <Grid Margin="20,16">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>
        <DockPanel Margin="0,0,0,14">
            <Button x:Name="Help" DockPanel.Dock="Right" Content="?" Width="36" VerticalAlignment="Top"
                    AutomationProperties.Name="About Directory Desk" ToolTip="How Directory Desk works and which permissions it uses."
                    Style="{DynamicResource DeskButton}"/>
            <StackPanel>
                <TextBlock Text="Directory Desk" Style="{DynamicResource Heading}" FontSize="28"/>
                <TextBlock x:Name="Identity" Foreground="{DynamicResource Muted}" Margin="0,4,0,0"/>
                <Border x:Name="AccessBanner" HorizontalAlignment="Left" CornerRadius="6" Padding="9,5" Margin="0,7,0,0">
                    <TextBlock x:Name="AccessStatus" TextWrapping="Wrap"/>
                </Border>
            </StackPanel>
        </DockPanel>
        <Border Grid.Row="1" Background="{DynamicResource Surface}" CornerRadius="11" Padding="12" Margin="0,0,0,12">
            <Grid>
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/>
                    <ColumnDefinition Width="195"/><ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>
                <TextBlock Text="Default OU" VerticalAlignment="Center" FontWeight="SemiBold" Margin="0,0,8,0"/>
                <ComboBox x:Name="DefaultOU" Grid.Column="1" Margin="0,0,8,0" IsEditable="True"
                          AutomationProperties.Name="Default organizational unit" Style="{DynamicResource DeskCombo}"
                          ToolTip="Choose an OU or paste its distinguished name."/>
                <Button x:Name="LoadOUs" Grid.Column="2" Content="Load OUs" Margin="0,0,12,0"
                        ToolTip="Reload organizational units from Active Directory." Style="{DynamicResource DeskButton}"/>
                <ComboBox x:Name="PasswordMode" Grid.Column="3" Margin="0,0,12,0" Style="{DynamicResource DeskCombo}"
                          AutomationProperties.Name="Temporary password mode">
                    <ComboBoxItem Content="Name initials"/><ComboBoxItem Content="Unique random password"/>
                </ComboBox>
                <CheckBox x:Name="EnableAccounts" Grid.Column="4" Content="Enable newly created accounts"
                          VerticalAlignment="Center" IsChecked="True" Style="{DynamicResource DeskCheck}"/>
            </Grid>
        </Border>
        <WrapPanel Grid.Row="2" Margin="0,0,0,5">
            <Button x:Name="ImportCsv" Content="Import CSV" ToolTip="Load a CSV into the preview and check the batch." Style="{DynamicResource PrimaryButton}"/>
            <Button x:Name="SaveTemplate" Content="Download CSV Template" ToolTip="Save a blank CSV with the supported column headers." Style="{DynamicResource DeskButton}"/>
            <Button x:Name="Generate" Content="Generate Usernames" ToolTip="Fill blank usernames using a random available suffix from 001 to 999." Style="{DynamicResource DeskButton}"/>
            <Button x:Name="ClearPreview" Content="Clear Preview" ToolTip="Clear the loaded rows, unsaved edits, and temporary password list." Style="{DynamicResource DeskButton}"/>
            <Button x:Name="CheckAll" Content="Check all" ToolTip="Check the Create box for every editable row." Style="{DynamicResource DeskButton}"/>
            <Button x:Name="UncheckAll" Content="Uncheck all" ToolTip="Clear the Create box for every editable row." Style="{DynamicResource DeskButton}"/>
        </WrapPanel>
        <Border Grid.Row="3" Background="{DynamicResource Surface}" CornerRadius="9" Padding="10,7" Margin="0,0,0,8">
            <WrapPanel>
                <TextBlock Text="Show" VerticalAlignment="Center" Margin="0,0,6,0"/>
                <ComboBox x:Name="BatchFilter" Width="145" Margin="0,0,12,0" SelectedIndex="0"
                          Style="{DynamicResource DeskCombo}" AutomationProperties.Name="Filter preview rows">
                    <ComboBoxItem Content="All rows"/><ComboBoxItem Content="Ready"/>
                    <ComboBoxItem Content="Needs attention"/><ComboBoxItem Content="Checked"/>
                </ComboBox>
                <TextBlock x:Name="BatchSummary" VerticalAlignment="Center" Margin="0,0,14,0" FontWeight="SemiBold"/>
                <ComboBox x:Name="BulkOU" Width="265" Margin="0,0,6,0" Style="{DynamicResource DeskCombo}"
                          AutomationProperties.Name="OU to apply to checked rows" ToolTip="Choose an OU for every checked row, including hidden rows."/>
                <Button x:Name="ApplyBulkOU" Content="Apply OU to checked" Margin="0" Style="{DynamicResource DeskButton}"
                        ToolTip="Set the target OU on all checked, editable rows in the batch."/>
            </WrapPanel>
        </Border>
        <DataGrid x:Name="Preview" Grid.Row="4" Style="{DynamicResource DeskGrid}" SelectionUnit="FullRow" SelectionMode="Single" Margin="0,0,0,12">
            <DataGrid.Columns>
                <DataGridTemplateColumn Header="Create" Width="65">
                    <DataGridTemplateColumn.CellTemplate>
                        <DataTemplate>
                            <CheckBox HorizontalAlignment="Center" VerticalAlignment="Center" IsEnabled="{Binding Editable}"
                                      IsChecked="{Binding Include, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}"
                                      AutomationProperties.Name="Include user in account creation" Style="{DynamicResource DeskCheck}"/>
                        </DataTemplate>
                    </DataGridTemplateColumn.CellTemplate>
                </DataGridTemplateColumn>
                <DataGridTextColumn Header="First name" Binding="{Binding FirstName}" Width="110" MinWidth="85"/>
                <DataGridTextColumn Header="Last name" Binding="{Binding LastName}" Width="110" MinWidth="85"/>
                <DataGridTextColumn Header="Username" Binding="{Binding Username}" Width="105" MinWidth="90"/>
                <DataGridTextColumn Header="Sign-in" Binding="{Binding SignIn}" Width="150" IsReadOnly="True"/>
                <DataGridTextColumn Header="Department" Binding="{Binding Department}" Width="105" MinWidth="85"/>
                <DataGridTemplateColumn Header="Target OU" Width="290" MinWidth="160">
                    <DataGridTemplateColumn.CellTemplate>
                        <DataTemplate>
                            <ComboBox Style="{DynamicResource DeskCombo}" Margin="3" IsEnabled="{Binding Editable}"
                                      ItemsSource="{Binding Tag, RelativeSource={RelativeSource AncestorType={x:Type DataGrid}}}"
                                      SelectedItem="{Binding TargetOU, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}"
                                      ToolTip="{Binding TargetOU}" AutomationProperties.Name="Target organizational unit"/>
                        </DataTemplate>
                    </DataGridTemplateColumn.CellTemplate>
                </DataGridTemplateColumn>
                <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="130" IsReadOnly="True"/>
                <DataGridTemplateColumn Header="Details" Width="*" MinWidth="240" IsReadOnly="True">
                    <DataGridTemplateColumn.CellTemplate>
                        <DataTemplate>
                            <TextBlock Text="{Binding Detail}" TextWrapping="Wrap" Margin="7,5" ToolTip="{Binding Detail}"/>
                        </DataTemplate>
                    </DataGridTemplateColumn.CellTemplate>
                </DataGridTemplateColumn>
            </DataGrid.Columns>
        </DataGrid>
        <StackPanel Grid.Row="5">
            <WrapPanel>
                <Button x:Name="Validate" Content="Validate" ToolTip="Check usernames and destination OUs." Style="{DynamicResource DeskButton}"/>
                <Button x:Name="Create" Content="Create Accounts" ToolTip="Confirm creation of checked, ready rows." Style="{DynamicResource PrimaryButton}"/>
                <Button x:Name="Passwords" Content="View Passwords" ToolTip="See temporary passwords created for the current batch." Style="{DynamicResource DeskButton}"/>
                <Button x:Name="ExportResults" Content="Export Results" ToolTip="Save the preview and processing results as a CSV." Style="{DynamicResource DeskButton}"/>
                <Button x:Name="ExportAudit" Content="Export Audit" ToolTip="Save a password-free audit report for this session." Style="{DynamicResource DeskButton}"/>
                <Button x:Name="DisabledReport" Content="Disabled Accounts" ToolTip="Review and export disabled users by OU or container." Style="{DynamicResource DeskButton}"/>
            </WrapPanel>
            <TextBlock x:Name="Status" Text="Import a CSV to begin." Foreground="{DynamicResource Muted}" TextWrapping="Wrap"/>
        </StackPanel>
    </Grid>
</Window>
'@
$grid = $form.FindName('Preview')
$status = $form.FindName('Status')
$identity = $form.FindName('Identity')
$identity.Text = "Running as $operator"
$accessBanner = $form.FindName('AccessBanner')
$accessStatus = $form.FindName('AccessStatus')
$defaultOU = $form.FindName('DefaultOU')
$loadOUs = $form.FindName('LoadOUs')
$mode = $form.FindName('PasswordMode')
$mode.SelectedIndex = 1
$enable = $form.FindName('EnableAccounts')
$batchFilter = $form.FindName('BatchFilter')
$batchSummary = $form.FindName('BatchSummary')
$bulkOU = $form.FindName('BulkOU')
$buttons = @{}
foreach ($name in @('Help', 'ImportCsv', 'SaveTemplate', 'Generate', 'ClearPreview', 'CheckAll', 'UncheckAll',
        'Validate', 'Create', 'Passwords', 'ExportResults', 'ExportAudit', 'DisabledReport', 'ApplyBulkOU')) {
    $buttons[$name] = $form.FindName($name)
}
$script:previewTable = $null
#endregion

#region 10 | Directory access status and preview validation
function Update-AccessBanner {
    $caution = $false
    $tip = $script:directoryAccessDetail
    $text = switch ($script:directoryAccess) {
        'Denied' {
            $caution = $true
            'AD access denied for the current Windows account.'
        }
        'Unavailable' {
            $caution = $true
            'AD access could not be verified. Check RSAT and the domain connection.'
        }
        'Connected' {
            $selectedOUs = @($script:rows | Where-Object { $_.Include -and $_.Status -eq 'Ready' } |
                Select-Object -ExpandProperty TargetOU -Unique)
            if (-not $script:validated -or -not $selectedOUs.Count) {
                if (@($script:rows | Where-Object { $_.Include -and $_.ReadAccessDenied }).Count) {
                    $caution = $true
                    'AD denied access to one or more checked rows. See Details.'
                } else {
                    'AD connected. Validate and check a row to assess its target OU.'
                }
            } else {
                $denied = @($selectedOUs | Where-Object { $script:ouCreationAccess[$_] -eq 'Denied' })
                $unknown = @($selectedOUs | Where-Object { $script:ouCreationAccess[$_] -ne 'Allowed' -and
                    $script:ouCreationAccess[$_] -ne 'Denied' })
                if ($denied.Count) {
                    $caution = $true
                    $paths = @($denied | ForEach-Object { Get-OUDisplayPath $_ }) -join "`r`n"
                    $tip = "User creation denied in:`r`n$paths"
                    "AD denies user creation in $($denied.Count) checked target OU(s)."
                } elseif ($unknown.Count) {
                    $caution = $true
                    'AD connected. Create-user permission could not be confirmed for every checked target OU.'
                } else {
                    $tip = 'AD reports Create User rights for the selected OUs. Password and activation rights are checked separately.'
                    'AD connected. Create-user permission confirmed for checked target OUs.'
                }
            }
        }
        default { 'Checking Active Directory access…' }
    }
    $accessStatus.Text = $text
    $accessStatus.ToolTip = if ($tip) { $tip } else { $null }
    $accessStatus.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty, $(if ($caution) { 'CautionText' } else { 'Text' }))
    $accessBanner.SetResourceReference([Windows.Controls.Border]::BackgroundProperty, $(if ($caution) { 'CautionBackground' } else { 'Header' }))
}

function Connect-DirectoryForPreview {
    try {
        $domain = Get-OnboardingDomain
        $script:directoryAccess = 'Connected'
        $script:directoryAccessDetail = ''
        $identity.Text = "Running as $operator  •  $($domain.DNSRoot)"
        return $domain
    } catch {
        $script:directoryAccess = if (Test-DirectoryAccessDenied $_) { 'Denied' } else { 'Unavailable' }
        $script:directoryAccessDetail = $_.Exception.Message
        $identity.Text = "Running as $operator"
        throw
    } finally { Update-AccessBanner }
}

function Update-OUCreationAccess {
    param([object[]]$Rows)

    foreach ($dn in @($Rows | Select-Object -ExpandProperty TargetOU -Unique)) {
        $script:ouCreationAccess[$dn] = Get-OUUserCreationAccess $dn $script:domain
    }
    Update-AccessBanner
}

function Test-RowNeedsAttention {
    param([string]$Status)

    return $Status -notin @('Ready', 'Created (enabled)', 'Created (disabled)')
}

function Update-PreviewFilter {
    if ($null -eq $script:previewTable) { return }
    $script:previewTable.DefaultView.RowFilter = switch ($batchFilter.SelectedIndex) {
        1 { "Status = 'Ready'" }
        2 { 'NeedsAttention = true' }
        3 { 'Include = true' }
        default { '' }
    }
    $batchSummary.Text = "$($script:previewTable.DefaultView.Count) shown · $($batchSummary.Tag)"
}

function Update-Buttons {
    $hasRows = $script:rows.Count -gt 0
    $buttons.Validate.IsEnabled = $hasRows
    $buttons.ClearPreview.IsEnabled = $hasRows
    $buttons.ExportResults.IsEnabled = $hasRows
    $buttons.Generate.IsEnabled = @($script:rows | Where-Object {
        -not $_.Username -and $_.Status -notlike 'Created (*)'
    }).Count -gt 0
    $buttons.Create.IsEnabled = $script:validated -and @($script:rows | Where-Object {
        $_.Include -and $_.Status -eq 'Ready'
    }).Count -gt 0
    $hasSelectableRows = @($script:rows | Where-Object Status -NotLike 'Created (*)').Count -gt 0
    $buttons.CheckAll.IsEnabled = $hasSelectableRows
    $buttons.UncheckAll.IsEnabled = $hasSelectableRows
    $buttons.Passwords.IsEnabled = $script:passwords.Count -gt 0
    $buttons.ExportAudit.IsEnabled = $script:auditRows.Count -gt 0
    $ready = 0
    $attention = 0
    $checked = 0
    foreach ($row in $script:rows) {
        if ($row.Status -eq 'Ready') { $ready++ }
        if (Test-RowNeedsAttention $row.Status) { $attention++ }
        if ($row.Include -and $row.Status -notlike 'Created (*)') { $checked++ }
    }
    $buttons.ApplyBulkOU.IsEnabled = $checked -gt 0 -and $null -ne $bulkOU.SelectedItem
    $batchSummary.Tag = "$ready ready · $attention need attention · $checked checked"
    $batchSummary.Text = "$(if ($script:previewTable) { $script:previewTable.DefaultView.Count } else { 0 }) shown · $($batchSummary.Tag)"
    Update-AccessBanner
}

function Complete-PreviewEdit {
    return $grid.CommitEdit([Windows.Controls.DataGridEditingUnit]::Cell, $true) -and
        $grid.CommitEdit([Windows.Controls.DataGridEditingUnit]::Row, $true)
}

function Get-OUDisplayPath {
    param([string]$DistinguishedName)

    if ($script:ouPathsByDN.ContainsKey($DistinguishedName)) {
        return $script:ouPathsByDN[$DistinguishedName]
    }
    return $DistinguishedName
}

function Resolve-OUSelection {
    param([string]$Selection)

    if ($script:ouDNsByPath.ContainsKey($Selection)) {
        return $script:ouDNsByPath[$Selection]
    }
    return $Selection
}

function Get-RowOUChoice {
    param($Row)

    if ($null -ne $Row.OUOverride -and -not $Row.OUOverride) { return $useDefaultOU }
    if ($Row.TargetOU) { return Get-OUDisplayPath $Row.TargetOU }
    return $useDefaultOU
}

function Sync-PreviewRow {
    param([System.Data.DataRow]$ViewRow)

    $row = $script:rows[[int]$ViewRow['SourceIndex']]
    if ($row.Status -like 'Created (*)') { return }
    $row.Include = [bool]$ViewRow['Include']
    $changed = $false
    foreach ($field in $editablePreviewFields) {
        $value = ([string]$ViewRow[$field]).Trim()
        if ($row.$field -ceq $value) { continue }
        $row.$field = $value
        $changed = $true
        if ($field -eq 'Username') {
            $row.GeneratedUsername = $false
            $row.UsernameIssue = ''
            $row.SignIn = ''
        }
    }
    $choice = [string]$ViewRow['TargetOU']
    if ($choice -and $choice -cne (Get-RowOUChoice $row)) {
        $row.OUOverride = if ($choice -ceq $useDefaultOU) { '' } else { Resolve-OUSelection $choice }
        $row.TargetOU = Get-RequestedTargetOU $row (Resolve-OUSelection $defaultOU.Text.Trim())
        $changed = $true
    }
    if ($changed) {
        $row.Status = 'Pending'
        $row.Detail = 'Validate this row again.'
        $script:validated = $false
        $status.Text = 'Preview changed. Validate the batch before creating accounts.'
        # Wait for the data-row edit to finish before updating derived display fields.
        $refreshDisplay = {
            $ViewRow['Status'] = $row.Status
            $ViewRow['Detail'] = $row.Detail
            $ViewRow['SignIn'] = $row.SignIn
            $ViewRow['NeedsAttention'] = $true
        }.GetNewClosure()
        [void]$form.Dispatcher.BeginInvoke([Windows.Threading.DispatcherPriority]::DataBind, [Action]$refreshDisplay)
    }
    Update-Buttons
}

$previewChanged = [System.Data.DataRowChangeEventHandler]{
    param($sender, $eventArgs)
    if ($eventArgs.Action -eq [System.Data.DataRowAction]::Change) {
        Sync-PreviewRow $eventArgs.Row
    }
}

function Show-PreviewRows {
    if ($null -ne $script:previewTable) {
        $script:previewTable.remove_RowChanged($previewChanged)
    }
    $grid.ItemsSource = $null
    $table = New-Object System.Data.DataTable
    foreach ($field in @('FirstName', 'LastName', 'Username', 'SignIn', 'Department', 'TargetOU', 'Status', 'Detail')) {
        [void]$table.Columns.Add($field, [string])
    }
    [void]$table.Columns.Add('SourceIndex', [int])
    [void]$table.Columns.Add('Include', [bool])
    [void]$table.Columns.Add('Editable', [bool])
    [void]$table.Columns.Add('NeedsAttention', [bool])

    $choices = [System.Collections.Generic.List[string]]::new()
    $choices.Add($useDefaultOU)
    foreach ($label in @($script:ouDNsByPath.Keys | Sort-Object)) { $choices.Add($label) }
    for ($index = 0; $index -lt $script:rows.Count; $index++) {
        $row = $script:rows[$index]
        $choice = Get-RowOUChoice $row
        if (-not $choices.Contains($choice)) { $choices.Add($choice) }
        $editable = $row.Status -notlike 'Created (*)'
        [void]$table.Rows.Add([object[]]@(
            $row.FirstName, $row.LastName, $row.Username, $row.SignIn, $row.Department, $choice,
            $row.Status, $row.Detail, $index, ($editable -and $row.Include), $editable, (Test-RowNeedsAttention $row.Status)
        ))
    }
    $grid.Tag = $choices
    $script:previewTable = $table
    $table.add_RowChanged($previewChanged)
    $grid.ItemsSource = $table.DefaultView
    Update-Buttons
    Update-PreviewFilter
}

function Invoke-Preview {
    param([switch]$GenerateMissingUsernames)

    if (-not (Complete-PreviewEdit)) { return }
    $script:validated = $false
    try {
        $status.Text = 'Checking Active Directory…'
        $script:domain = Connect-DirectoryForPreview
        if (-not $script:ouListLoaded) { Update-OUList -Domain $script:domain -Quiet }
        if ($GenerateMissingUsernames) {
            $generatedCount = Set-GeneratedUsernames $script:rows $script:domain
        }
        $counts = @{}
        foreach ($row in $script:rows) {
            if ($row.Username) { $counts[$row.Username] = [int]$counts[$row.Username] + 1 }
        }
        $cache = @{}
        $defaultOUDN = Resolve-OUSelection $defaultOU.Text.Trim()
        foreach ($row in $script:rows) {
            if ($row.Status -notlike 'Created (*)') {
                Set-PreviewStatus $row $script:domain $defaultOUDN $counts $cache
            }
        }
        $script:validated = $true
        $script:ouCreationAccess = @{}
        Update-OUCreationAccess @($script:rows | Where-Object Status -eq 'Ready')
        $readyCount = @($script:rows | Where-Object Status -eq 'Ready').Count
        $summary = "$readyCount of $($script:rows.Count) rows ready."
        $status.Text = if ($GenerateMissingUsernames) { "Generated $generatedCount username(s). $summary" } else { $summary }
        $deniedRows = @($script:rows | Where-Object { $_.ReadAccessDenied -and $_.Status -notlike 'Created (*)' })
        if ($deniedRows.Count) {
            Show-DirectoryAccessDenied 'validate one or more rows' "$($deniedRows.Count) row(s) could not be validated. See Details for the affected rows."
        }
    } catch {
        $script:validated = $false
        $status.Text = 'AD validation unavailable. Check RSAT and domain connectivity.'
        Show-DirectoryReadError 'Active Directory validation' 'read the directory for validation' $_
    } finally {
        Show-PreviewRows
    }
}
#endregion

#region 11 | Organizational unit discovery
function Update-OUList {
    param($Domain, [switch]$Quiet)

    if ($script:loadingOUs) { return }
    if (-not $Quiet -and -not (Complete-PreviewEdit)) { return }
    $script:loadingOUs = $true
    $loadOUs.IsEnabled = $false
    try {
        $lookupDomain = if ($Domain) { $Domain } else { Connect-DirectoryForPreview }
        $previousDefault = Resolve-OUSelection $defaultOU.Text.Trim()
        $previousBulkOU = Resolve-OUSelection ([string]$bulkOU.SelectedItem)
        $entries = @(Get-ADOrganizationalUnit -Filter '*' -SearchBase $lookupDomain.DistinguishedName `
            -SearchScope Subtree -Server $lookupDomain.PDCEmulator -Properties CanonicalName -ErrorAction Stop |
            ForEach-Object {
                [pscustomobject]@{
                    DN = $_.DistinguishedName
                    Path = if ($_.CanonicalName) { "$($_.CanonicalName)/" } else { $_.DistinguishedName }
                }
            })

        $pathsByDN = @{}
        $dnsByPath = @{}
        foreach ($group in @($entries | Group-Object Path)) {
            foreach ($entry in $group.Group) {
                $label = if ($group.Count -gt 1) { "$($entry.Path) [$($entry.DN)]" } else { $entry.Path }
                $pathsByDN[$entry.DN] = $label
                $dnsByPath[$label] = $entry.DN
            }
        }
        $script:ouPathsByDN = $pathsByDN
        $script:ouDNsByPath = $dnsByPath
        $defaultOU.ItemsSource = [string[]]@($dnsByPath.Keys | Sort-Object)
        $bulkOU.ItemsSource = $defaultOU.ItemsSource
        $bulkOU.SelectedItem = Get-OUDisplayPath $previousBulkOU
        $defaultOU.Text = Get-OUDisplayPath $previousDefault
        $script:ouListLoaded = $true
        if ($Quiet) { return }
        Show-PreviewRows
        $identity.Text = "Running as $operator  •  $($lookupDomain.DNSRoot)"
        $status.Text = if ($entries.Count) {
            "$($entries.Count) OUs loaded. Choose a default or set Target OU per row."
        } else { 'No OUs were returned. Check your AD access or enter an OU DN.' }
    } catch {
        if (-not $Quiet) {
            $status.Text = 'Could not load OUs.'
            Show-DirectoryReadError 'Load organizational units' 'read organizational units' $_
        }
    } finally {
        $script:loadingOUs = $false
        $loadOUs.IsEnabled = $true
    }
}

function Set-BulkTargetOU {
    if (-not (Complete-PreviewEdit) -or $null -eq $bulkOU.SelectedItem) { return }
    $choice = [string]$bulkOU.SelectedItem
    if (-not $script:ouDNsByPath.ContainsKey($choice)) { return }
    $targetDN = $script:ouDNsByPath[$choice]
    $changed = 0
    foreach ($row in $script:rows) {
        if (-not $row.Include -or $row.Status -like 'Created (*)' -or $row.OUOverride -eq $targetDN) { continue }
        $row.OUOverride = $targetDN
        $row.TargetOU = $targetDN
        $row.Status = 'Pending'
        $row.Detail = 'Target OU changed. Validate this row again.'
        $changed++
    }
    if ($changed) {
        $script:validated = $false
        Show-PreviewRows
        $status.Text = "Set the target OU for $changed row(s). Validate the batch before creating accounts."
    } else {
        $status.Text = 'No checked, editable rows need this OU change.'
    }
}
#endregion

#region 12 | CSV exports and disabled accounts report
function Export-DeskCsv {
    param($Owner, [string]$FileName, [object[]]$Rows, [string[]]$Columns)

    $dialog = New-Object Microsoft.Win32.SaveFileDialog
    $dialog.Filter = 'CSV files (*.csv)|*.csv'
    $dialog.FileName = $FileName
    $dialog.DefaultExt = '.csv'
    $dialog.AddExtension = $true
    $dialog.OverwritePrompt = $true
    if ($dialog.ShowDialog($Owner) -ne $true) { return $false }
    $Rows | ForEach-Object {
        $record = [ordered]@{}
        foreach ($column in $Columns) {
            $value = [string]$_.$column
            if ($value -match '^\s*[=+@-]') { $value = "'" + $value }
            $record[$column] = $value
        }
        [pscustomobject]$record
    } | Export-Csv -LiteralPath $dialog.FileName -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
    return $true
}

function Show-DisabledAccountReport {
    try {
        $domain = Get-OnboardingDomain
        $reportTime = [DateTime]::UtcNow.ToString('o')
        $accounts = @(Get-ADUser -Filter 'Enabled -eq $false' -SearchBase $domain.DistinguishedName `
            -SearchScope Subtree -Server $domain.PDCEmulator -Properties DisplayName, Department -ErrorAction Stop |
            ForEach-Object {
                [pscustomobject][ordered]@{
                    ParentOUOrContainer = $_.DistinguishedName -replace '^(?:\\.|[^\\,])+,', ''
                    Username = $_.SamAccountName
                    DisplayName = $_.DisplayName
                    SignIn = $_.UserPrincipalName
                    Department = $_.Department
                    Status = 'Disabled'
                    DistinguishedName = $_.DistinguishedName
                    Domain = $domain.DNSRoot
                    DomainController = $domain.PDCEmulator
                    ReportTimeUtc = $reportTime
                }
            } | Sort-Object ParentOUOrContainer, Username)
    } catch {
        $status.Text = 'Could not read disabled accounts.'
        Show-DirectoryReadError 'Disabled accounts' 'read disabled accounts' $_
        return
    }

    $report = New-DeskWindow @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Disabled accounts" WindowStartupLocation="CenterOwner" ShowInTaskbar="False" Width="1040" Height="600"
        MinWidth="680" MinHeight="390" Background="{DynamicResource Canvas}" Foreground="{DynamicResource Text}" FontFamily="Segoe UI" FontSize="13">
    <Grid Margin="18">
        <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
        <TextBlock Text="Disabled accounts" Style="{DynamicResource Heading}" Margin="0,0,0,12"/>
        <ComboBox x:Name="Scope" Grid.Row="1" Margin="0,0,0,10" Style="{DynamicResource DeskCombo}" AutomationProperties.Name="Filter by OU or container"/>
        <DataGrid x:Name="Accounts" Grid.Row="2" Style="{DynamicResource DeskGrid}" IsReadOnly="True" Margin="0,0,0,12">
            <DataGrid.Columns>
                <DataGridTextColumn Header="OU or container" Binding="{Binding ParentOUOrContainer}" Width="*" MinWidth="280"/>
                <DataGridTextColumn Header="Username" Binding="{Binding Username}" Width="120"/>
                <DataGridTextColumn Header="Display name" Binding="{Binding DisplayName}" Width="155"/>
                <DataGridTextColumn Header="Sign-in" Binding="{Binding SignIn}" Width="170"/>
                <DataGridTextColumn Header="Department" Binding="{Binding Department}" Width="110"/>
            </DataGrid.Columns>
        </DataGrid>
        <DockPanel Grid.Row="3">
            <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
                <Button x:Name="Export" Content="Export CSV" Style="{DynamicResource PrimaryButton}" ToolTip="Save the currently displayed disabled accounts."/>
                <Button Content="Close" IsCancel="True" Style="{DynamicResource DeskButton}"/>
            </StackPanel>
            <TextBlock x:Name="Count" Foreground="{DynamicResource Muted}" VerticalAlignment="Center" TextWrapping="Wrap"/>
        </DockPanel>
    </Grid>
</Window>
'@
    $report.Owner = $form
    $report.Title = "Disabled accounts — $($domain.DNSRoot)"
    $scope = $report.FindName('Scope')
    $results = $report.FindName('Accounts')
    $count = $report.FindName('Count')
    $export = $report.FindName('Export')
    $state = @{ Visible = @() }
    $columns = @('ParentOUOrContainer', 'Username', 'DisplayName', 'SignIn', 'Department', 'Status',
        'DistinguishedName', 'Domain', 'DomainController', 'ReportTimeUtc')
    $scope.ItemsSource = [string[]](@('All OUs and containers') + @(
        $accounts | Select-Object -ExpandProperty ParentOUOrContainer -Unique
    ))
    $scope.Add_SelectionChanged({
        $state.Visible = if ($scope.SelectedIndex -eq 0) { $accounts } else {
            @($accounts | Where-Object ParentOUOrContainer -eq $scope.SelectedItem)
        }
        $state.Visible = @($state.Visible | Where-Object { $null -ne $_ })
        $table = New-Object System.Data.DataTable
        foreach ($column in $columns) { [void]$table.Columns.Add($column, [string]) }
        foreach ($account in $state.Visible) {
            $values = foreach ($column in $columns) { [string]$account.$column }
            [void]$table.Rows.Add([object[]]$values)
        }
        $results.ItemsSource = $table.DefaultView
        $count.Text = "Showing $($state.Visible.Count) of $($accounts.Count) disabled accounts."
        $export.IsEnabled = $state.Visible.Count -gt 0
    }.GetNewClosure())
    $exportCsv = ${function:Export-DeskCsv}
    $export.Add_Click({
        try {
            if (& $exportCsv $report 'AD-Disabled-Accounts.csv' $state.Visible $columns) {
                $count.Text = "Exported $($state.Visible.Count) disabled accounts."
            }
        } catch {
            $count.Text = "Export failed. $($_.Exception.Message)"
        }
    }.GetNewClosure())
    $scope.SelectedIndex = 0
    [void]$report.ShowDialog()
}
#endregion

#region 13 | Creation review and session audit
function Show-CreationReview {
    param([object[]]$Selected, [bool]$Random, [bool]$Enable, [bool]$AccessUnconfirmed)

    $dialog = New-DeskDialog 'Review account creation' 820 540
    $content = [Windows.Markup.XamlReader]::Parse(@'
<Grid xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
    <TextBlock x:Name="RunSummary" TextWrapping="Wrap" Margin="0,0,0,12"/>
    <DataGrid x:Name="Plan" Grid.Row="1" Style="{DynamicResource DeskGrid}" IsReadOnly="True"
              VirtualizingPanel.IsVirtualizingWhenGrouping="True">
        <DataGrid.GroupStyle>
            <GroupStyle>
                <GroupStyle.HeaderTemplate>
                    <DataTemplate>
                        <Border Background="{DynamicResource Header}" Padding="10,7" Margin="0,4,0,0">
                            <TextBlock Text="{Binding Name}" FontWeight="SemiBold" TextWrapping="Wrap"/>
                        </Border>
                    </DataTemplate>
                </GroupStyle.HeaderTemplate>
            </GroupStyle>
        </DataGrid.GroupStyle>
        <DataGrid.Columns>
            <DataGridTextColumn Header="Full name" Binding="{Binding FullName}" Width="*"/>
            <DataGridTextColumn Header="Username" Binding="{Binding Username}" Width="145"/>
            <DataGridTextColumn Header="Sign-in" Binding="{Binding SignIn}" Width="240"/>
        </DataGrid.Columns>
    </DataGrid>
</Grid>
'@)
    $accountState = if ($Enable) { 'Enabled' } else { 'Disabled' }
    $passwordMode = if ($Random) { 'Unique random password' } else { 'Name initials' }
    $summary = "$($Selected.Count) account(s) · $accountState · $passwordMode`r`nRunning as $operator in $($script:domain.DNSRoot)."
    if ($AccessUnconfirmed) {
        $summary += "`r`nCaution: Create-user permission could not be confirmed for every target OU."
    }
    if ($Enable -and -not $Random) {
        $summary += "`r`nName initials mode uses a predictable temporary password. Users must change it at first sign-in."
    }
    $content.FindName('RunSummary').Text = $summary
    $table = New-Object System.Data.DataTable
    foreach ($column in @('TargetOU', 'FullName', 'Username', 'SignIn')) {
        [void]$table.Columns.Add($column, [string])
    }
    foreach ($row in $Selected) {
        [void]$table.Rows.Add([object[]]@(
            (Get-OUDisplayPath $row.TargetOU), "$($row.FirstName) $($row.LastName)", $row.Username, $row.SignIn
        ))
    }
    $table.DefaultView.Sort = 'TargetOU, FullName, Username'
    $view = [Windows.Data.ListCollectionView]::new([System.Collections.IList]$table.DefaultView)
    $view.GroupDescriptions.Add([Windows.Data.PropertyGroupDescription]::new('TargetOU'))
    $content.FindName('Plan').ItemsSource = $view
    $dialog.FindName('Body').Content = $content
    $dismiss = $dialog.FindName('Dismiss')
    $dismiss.Content = 'Cancel'
    $dismiss.Add_Loaded({ param($sender, $eventArgs) [void]$sender.Focus() })
    $create = New-Object Windows.Controls.Button
    $create.Content = 'Create accounts'
    $create.SetResourceReference([Windows.FrameworkElement]::StyleProperty, 'PrimaryButton')
    $create.Add_Click({ param($sender, $eventArgs) [Windows.Window]::GetWindow($sender).DialogResult = $true })
    [void]$dialog.FindName('Actions').Children.Add($create)
    return $dialog.ShowDialog() -eq $true
}

function Add-RunAudit {
    param([guid]$RunId, [string]$StartedAtUtc, [hashtable]$SelectedRows, [hashtable]$AttemptedRows,
          [bool]$Random, [bool]$Enable)

    $finishedAtUtc = [DateTime]::UtcNow.ToString('o')
    $passwordMode = if ($Random) { 'Unique random password' } else { 'Name initials' }
    foreach ($row in $script:rows) {
        $selected = $SelectedRows.ContainsKey($row.Number)
        $attempted = $AttemptedRows.ContainsKey($row.Number)
        $outcome = if ($attempted) { $row.Status } else { 'Skipped' }
        # Use controlled descriptions and error types so the export never copies exception text or credentials.
        $reason = if ($attempted) {
            if ($row.Status -eq 'Already exists') { 'An account matched the username or sign-in during the final check.' }
            elseif ($row.CreationAccessDenied) { "Access denied at $($row.FailureStage)." }
            elseif ($row.FailureStage) { "Failed at $($row.FailureStage)." }
            elseif ($row.Status -in @('Created (enabled)', 'Created (disabled)')) { 'Account creation and password setup completed.' }
            else { 'No completed result was reported.' }
        } elseif ($selected) { 'Run stopped before processing this row.' }
        elseif ($row.Status -like 'Created (*)') { 'Already processed in this session.' }
        elseif (-not $row.Include) { 'Create checkbox was unchecked.' }
        else { "Row was marked $($row.Status) at confirmation." }
        $script:auditRows.Add([pscustomobject][ordered]@{
            RunId = $RunId
            StartedAtUtc = $StartedAtUtc
            FinishedAtUtc = $finishedAtUtc
            Operator = $operator
            Domain = $script:domain.DNSRoot
            DomainController = $script:domain.PDCEmulator
            CsvRecord = $row.Number
            FullName = "$($row.FirstName) $($row.LastName)"
            Username = $row.Username
            SignIn = $row.SignIn
            TargetOU = $row.TargetOU
            SelectedForCreation = $selected
            EnableRequested = $Enable
            PasswordMode = $passwordMode
            Outcome = $outcome
            Reason = $reason
            ErrorType = if ($attempted) { $row.ErrorType } else { '' }
        })
    }
}

function Export-SessionAudit {
    try {
        if ($script:auditRows.Count -eq 0) { return }
        $columns = @($script:auditRows[0].PSObject.Properties.Name)
        if (Export-DeskCsv $form 'Directory-Desk-Audit.csv' $script:auditRows.ToArray() $columns) {
            $status.Text = "Exported $($script:auditRows.Count) audit record(s)."
        }
    } catch { [void](Show-AppMessage 'Export audit' $_.Exception.Message) }
}

function New-SelectedAccounts {
    if (-not (Complete-PreviewEdit) -or -not $script:validated) { return }
    $selected = @($script:rows | Where-Object { $_.Include -and $_.Status -eq 'Ready' })
    if (-not $selected.Count) { return }
    Update-OUCreationAccess $selected
    $targetOUs = @($selected | Select-Object -ExpandProperty TargetOU -Unique)
    $denied = @($targetOUs | Where-Object { $script:ouCreationAccess[$_] -eq 'Denied' })
    if ($denied.Count) {
        $paths = @($denied | ForEach-Object { Get-OUDisplayPath $_ }) -join "`r`n"
        Show-DirectoryAccessDenied 'create users in these target OUs' "$paths`r`n`r`nUncheck those rows or choose a different target OU."
        return
    }
    $unconfirmed = @($targetOUs | Where-Object { $script:ouCreationAccess[$_] -eq 'Unconfirmed' }).Count -gt 0
    $random = $mode.SelectedIndex -eq 1
    $activate = $enable.IsChecked -eq $true
    if (-not (Show-CreationReview $selected $random $activate $unconfirmed)) { return }

    $runId = [guid]::NewGuid()
    $startedAtUtc = [DateTime]::UtcNow.ToString('o')
    $selectedRows = @{}
    $attemptedRows = @{}
    foreach ($row in $selected) { $selectedRows[$row.Number] = $true }
    $form.Cursor = [Windows.Input.Cursors]::Wait
    try {
        foreach ($row in $selected) {
            $attemptedRows[$row.Number] = $true
            $credential = Invoke-AccountCreation $row $script:domain $random $activate
            if ($credential) { $script:passwords.Add($credential) }
        }
        $created = @($selected | Where-Object { $_.Status -in @('Created (enabled)', 'Created (disabled)') }).Count
        $status.Text = "$created of $($selected.Count) selected accounts completed. Review the row results."
    } finally {
        $form.ClearValue([Windows.FrameworkElement]::CursorProperty)
        Add-RunAudit $runId $startedAtUtc $selectedRows $attemptedRows $random $activate
        Show-PreviewRows
    }
    $deniedRows = @($selected | Where-Object CreationAccessDenied)
    if ($deniedRows.Count) {
        $steps = @($deniedRows | Group-Object FailureStage | ForEach-Object { "$($_.Name): $($_.Count)" }) -join "`r`n"
        $details = "$($deniedRows.Count) row(s) were blocked:`r`n$steps`r`n`r`nSee Status and Details for each row. Accounts marked Created (setup incomplete) already exist."
        Show-DirectoryAccessDenied 'complete account creation for the affected rows' $details
    }
}
#endregion

#region 14 | Interface actions and application startup
function Set-CreateCheckboxes {
    param([bool]$Checked)

    if (-not (Complete-PreviewEdit)) { return }
    foreach ($row in $script:rows) {
        if ($row.Status -notlike 'Created (*)') { $row.Include = $Checked }
    }
    Show-PreviewRows
}

$buttons.Help.Add_Click({ Show-AboutDialog })
$buttons.CheckAll.Add_Click({ Set-CreateCheckboxes $true })
$buttons.UncheckAll.Add_Click({ Set-CreateCheckboxes $false })
$buttons.Validate.Add_Click({ Invoke-Preview })
$buttons.Generate.Add_Click({ Invoke-Preview -GenerateMissingUsernames })
$buttons.Create.Add_Click({ New-SelectedAccounts })
$buttons.DisabledReport.Add_Click({ Show-DisabledAccountReport })
$buttons.ApplyBulkOU.Add_Click({ Set-BulkTargetOU })
$buttons.ExportAudit.Add_Click({ Export-SessionAudit })
$batchFilter.Add_SelectionChanged({
    if (Complete-PreviewEdit) { Update-PreviewFilter }
})
$bulkOU.Add_SelectionChanged({ Update-Buttons })
$loadOUs.Add_Click({ Update-OUList })
$defaultOU.Add_DropDownOpened({ if (-not $script:ouListLoaded) { Update-OUList } })
$defaultOU.AddHandler([Windows.Controls.Primitives.TextBoxBase]::TextChangedEvent, [Windows.Controls.TextChangedEventHandler]{
    if ($script:loadingOUs) { return }
    $script:validated = $false
    if ($script:rows.Count) { $status.Text = 'Default OU changed. Validate the batch again.' }
    Update-Buttons
})
$grid.Add_BeginningEdit({
    param($sender, $eventArgs)
    if (-not [bool]$eventArgs.Row.Item['Editable']) { $eventArgs.Cancel = $true }
})
$grid.Add_MouseDoubleClick({
    param($sender, $eventArgs)
    $current = $sender.CurrentCell
    if (-not $current.Column -or $current.Column.Header -ne 'Details') { return }
    if ($current.Item -is [System.Data.DataRowView] -and $current.Item['Detail']) {
        [void](Show-AppMessage 'Account details' ([string]$current.Item['Detail']))
    }
})
$buttons.ImportCsv.Add_Click({
    if (-not (Complete-PreviewEdit)) { return }
    $dialog = New-Object Microsoft.Win32.OpenFileDialog
    $dialog.Title = 'Import onboarding CSV'
    $dialog.Filter = 'CSV files (*.csv)|*.csv'
    try {
        if ($dialog.ShowDialog($form) -ne $true) { return }
        $imported = @(Read-OnboardingCsv $dialog.FileName)
        if (-not $imported.Count) { throw 'The CSV has no user records.' }
        $script:rows = $imported
        $script:passwords.Clear()
        Invoke-Preview
    } catch { [void](Show-AppMessage 'CSV import' $_.Exception.Message) }
})
$buttons.SaveTemplate.Add_Click({
    $dialog = New-Object Microsoft.Win32.SaveFileDialog
    $dialog.Filter = 'CSV files (*.csv)|*.csv'
    $dialog.FileName = 'AD-Onboarding-Template.csv'
    $dialog.DefaultExt = '.csv'
    $dialog.AddExtension = $true
    try {
        if ($dialog.ShowDialog($form) -ne $true) { return }
        Set-Content -LiteralPath $dialog.FileName -Value 'FirstName,LastName,Username,Department,TargetOU' -Encoding UTF8
        $status.Text = 'CSV template saved.'
    } catch { [void](Show-AppMessage 'Save CSV template' $_.Exception.Message) }
})
$buttons.ClearPreview.Add_Click({
    [void]$grid.CancelEdit([Windows.Controls.DataGridEditingUnit]::Cell)
    [void]$grid.CancelEdit([Windows.Controls.DataGridEditingUnit]::Row)
    $script:rows = @()
    $script:passwords.Clear()
    $script:validated = $false
    Show-PreviewRows
    $status.Text = 'Preview cleared. Choose Import CSV to load another batch.'
})
$buttons.Passwords.Add_Click({
    $dialog = New-DeskDialog 'Temporary passwords' 690 400
    $passwordView = New-Object Windows.Controls.TextBox
    $passwordView.IsReadOnly = $true
    $passwordView.Padding = [Windows.Thickness]::new(12)
    $passwordView.FontFamily = [Windows.Media.FontFamily]::new('Consolas')
    $passwordView.HorizontalScrollBarVisibility = 'Auto'
    $passwordView.VerticalScrollBarVisibility = 'Auto'
    $passwordView.SetResourceReference([Windows.Controls.Control]::BackgroundProperty, 'Surface')
    $passwordView.SetResourceReference([Windows.Controls.Control]::ForegroundProperty, 'Text')
    $passwordView.Text = ($script:passwords | ForEach-Object { "$($_.Username)    $($_.Password)" }) -join "`r`n"
    $dialog.FindName('Body').Content = $passwordView
    try { [void]$dialog.ShowDialog() } finally { $passwordView.Clear() }
})
$buttons.ExportResults.Add_Click({
    if (-not (Complete-PreviewEdit)) { return }
    try {
        $columns = @('Number', 'FirstName', 'LastName', 'Username', 'SignIn', 'Department', 'TargetOU', 'Status', 'Detail')
        if (Export-DeskCsv $form 'AD-Onboarding-Results.csv' $script:rows $columns) {
            $status.Text = 'Results exported.'
        }
    } catch { [void](Show-AppMessage 'Export results' $_.Exception.Message) }
})

Show-PreviewRows
$form.Add_ContentRendered({
    if ($script:directoryAccess -ne 'Checking') { return }
    try {
        $script:domain = Connect-DirectoryForPreview
    } catch {
        # The access banner already explains the startup check result.
    }
})
try { [void]$form.ShowDialog() } finally { $script:passwords.Clear() }
#endregion
