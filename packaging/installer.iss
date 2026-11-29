; Inno Setup script — shows the ECIT EULA as an accept screen before installing.
#define AppName "Endpoint Security Check for Windows"
#define AppVersion "0.1.0"

[Setup]
AppId={{13D0725A-AAD7-455B-8D6F-6EE6B97EC6FB}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=ECIT IT Services
AppPublisherURL=https://ecit.co.il
AppSupportURL=mailto:info@ecit.co.il
DefaultDirName={autopf}\Endpoint Security Check for Windows
DefaultGroupName=ECIT
LicenseFile=..\resources\EULA.txt
OutputDir=..\dist
OutputBaseFilename=Endpoint-Security-Check-for-Windows-{#AppVersion}-setup
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
UninstallDisplayIcon={app}\Endpoint Security Check for Windows.exe

[Files]
Source: "..\dist\Endpoint Security Check for Windows\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{group}\Endpoint Security Check for Windows"; Filename: "{app}\Endpoint Security Check for Windows.exe"
Name: "{autodesktop}\Endpoint Security Check for Windows"; Filename: "{app}\Endpoint Security Check for Windows.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"

[Run]
Filename: "{app}\Endpoint Security Check for Windows.exe"; Description: "Launch Endpoint Security Check for Windows"; Flags: postinstall nowait skipifsilent
