@echo off
setlocal DisableDelayedExpansion
set "AD_ONBOARDING_SCRIPT=%~dp0AD-Onboarding.ps1"

rem Build the hidden launcher command in sections for readability.
set "AD_LAUNCH_SETUP=$ErrorActionPreference = 'Stop'; Add-Type -AssemblyName System.Windows.Forms; $caption = 'AD Onboarding';"
set "AD_LAUNCH_CHECK=if (-not (Test-Path -LiteralPath $env:AD_ONBOARDING_SCRIPT -PathType Leaf)) { throw 'Place AD-Onboarding.ps1 in the same folder as this launcher.' }; $effective = Get-ExecutionPolicy; $scopes = Get-ExecutionPolicy -List;"
set "AD_LAUNCH_GUARD=$protected = $scopes | Where-Object { ($_.Scope -in @('MachinePolicy','UserPolicy','Process') -and $_.ExecutionPolicy -ne 'Undefined') -or ($_.Scope -eq 'LocalMachine' -and $_.ExecutionPolicy -in @('Restricted','AllSigned')) };"
set "AD_LAUNCH_CONSENT=if ($effective -eq 'Restricted' -and -not $protected) { $message = 'PowerShell is currently blocking scripts. Set the execution policy to RemoteSigned for your Windows account? This setting persists after you close the app and applies to other PowerShell scripts you run.'; $answer = [System.Windows.Forms.MessageBox]::Show($message, $caption, 'YesNo', 'Question', 'Button2'); if ($answer -ne 'Yes') { exit 0 }; Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned -Force -ErrorAction Stop; if ((Get-ExecutionPolicy) -ne 'RemoteSigned') { throw 'RemoteSigned did not become the effective execution policy.' } };"
set "AD_LAUNCH_RUN=if ((Get-ExecutionPolicy) -eq 'Restricted') { throw 'An existing PowerShell policy blocks this script. Contact your administrator about running AD Onboarding.' }; & $env:AD_ONBOARDING_SCRIPT -HiddenLauncher"
set "AD_LAUNCH_ERROR=[void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message, $caption, 'OK', 'Error'); exit 1"

rem Start a separate hidden PowerShell process so CMD can close immediately.
start "" /min "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -STA -WindowStyle Hidden -Command "%AD_LAUNCH_SETUP% try { %AD_LAUNCH_CHECK% %AD_LAUNCH_GUARD% %AD_LAUNCH_CONSENT% %AD_LAUNCH_RUN% } catch { %AD_LAUNCH_ERROR% }"
exit /b %ERRORLEVEL%
