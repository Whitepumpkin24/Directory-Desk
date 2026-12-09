; Directory Desk installer for Inno Setup 6 or later.
#define AppName "Directory Desk"
#define AppVersion "1.0.0"
#define AppPublisher "Whitepumpkin24"
#define AppLauncher "AD-Onboarding.bat"
#define AppIcon "DirectoryDesk.ico"
#define TaskbarId "Whitepumpkin24.DirectoryDesk"

[Setup]
AppId={{BFFBE76F-BEA8-42C5-B9E4-D05183169957}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={localappdata}\Programs\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
MinVersion=10.0
OutputDir=dist
OutputBaseFilename=Directory-Desk-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupIconFile={#AppIcon}
UninstallDisplayIcon={app}\{#AppIcon}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Files]
Source: "AD-Onboarding.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#AppLauncher}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#AppIcon}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppLauncher}"; WorkingDir: "{app}"; IconFilename: "{app}\{#AppIcon}"; AppUserModelID: "{#TaskbarId}"
Name: "{userdesktop}\{#AppName}"; Filename: "{app}\{#AppLauncher}"; WorkingDir: "{app}"; IconFilename: "{app}\{#AppIcon}"; AppUserModelID: "{#TaskbarId}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppLauncher}"; WorkingDir: "{app}"; Description: "Launch {#AppName}"; Flags: shellexec postinstall nowait skipifsilent unchecked
