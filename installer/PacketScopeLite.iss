
#define MyAppName "PacketScope Lite"
#define MyAppVersion "1.0.0"
#define MyAppExeName "PacketScopeLite.exe"

[Setup]
AppId=PacketScopeLite
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher=Ka-SangJin

DefaultDirName={localappdata}\Programs\PacketScopeLite
DefaultGroupName={#MyAppName}

PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible

OutputDir=..\installer-output
OutputBaseFilename=PacketScopeLite_Setup

Compression=lzma
SolidCompression=yes
WizardStyle=modern

UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts"; Flags: unchecked

[Files]
Source: "..\dist\PacketScopeLite\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\PacketScope Lite"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"
Name: "{autodesktop}\PacketScope Lite"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch PacketScope Lite"; Flags: nowait postinstall skipifsilent
