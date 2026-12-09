# Directory Desk

Directory Desk is a Windows PowerShell desktop tool for onboarding users in on-premises Active Directory. It lets you import a CSV, review and validate account details, and create the accounts you select under your current Windows credentials.

## Features

- Preview and edit rows, generate usernames, and assign a default or per-user organizational unit (OU).
- Validate a batch and review the account creation plan before applying changes.
- Create enabled or disabled accounts and require a password change at first sign-in.
- View temporary passwords for the current batch and export results or an audit CSV.
- Review disabled accounts by OU or container and export the selected view.

## Requirements

- Windows 10 or 11 with Windows PowerShell 5.1.
- The Active Directory PowerShell module from RSAT and connectivity to an on-premises domain controller.
- A domain account with delegated permissions for the target OUs and the actions you need.

On supported Windows clients, install **RSAT: Active Directory Domain Services and Lightweight Directory Services Tools** from Optional Features. [Microsoft RSAT installation guide](https://learn.microsoft.com/windows-server/administration/install-remote-server-administration-tools)

## Install or run from source

- **Installer** — Run the setup executable, then open **Directory Desk** from the Start menu. Setup installs for the current Windows user.
- **Source** — Keep `AD-Onboarding.ps1`, `AD-Onboarding.bat`, and `DirectoryDesk.ico` in the same folder, then double-click `AD-Onboarding.bat`.

## Onboard users

![Onboarding workflow from CSV preparation and validation through account creation and export](docs/onboarding-workflow.png)

1. Open **Download CSV Template** and fill in the rows.
2. Select **Import CSV**. Choose the default OU or assign an OU to individual rows.
3. Select **Generate Usernames** if you left usernames blank, then select **Validate**.
4. Check the rows you want to create, select **Create Accounts**, and confirm the plan.
5. Use **View Passwords** to retrieve temporary passwords and **Export Audit** to save the outcome. Clearing the preview or successfully importing a new CSV clears the temporary password list.

```csv
FirstName,LastName,Username,Department,TargetOU
Harold,Clyde,hclyde,IT,"OU=New Hires,DC=example,DC=com"
```

Only `FirstName` and `LastName` are required. A blank `TargetOU` uses the selected default OU. Use the default **Unique random password** mode for real accounts. The **Name initials** mode uses a predictable temporary password and is intended for lab use. Keep working CSVs, audit exports, and temporary passwords out of GitHub.

## Review disabled accounts

![Disabled accounts workflow showing how to open the report, choose an OU or container, and export the displayed users](docs/disabled-accounts-workflow.png)

## Build the installer

Open `AD-Onboarding.iss` in Inno Setup 6 or later and choose **Build → Compile**. Version 1.0.1 builds to `dist/Directory-Desk-Setup-1.0.1.exe`. Update `AppVersion` in the installer script before building a new release. Upload the installer executable as a GitHub Release asset.

## Run the offline self-test

```powershell
powershell.exe -NoProfile -STA -File .\AD-Onboarding.ps1 -SelfTest
```
