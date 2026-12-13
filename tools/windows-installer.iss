; 本地构建单个离线安装文件；不发布任何内容。
#define AppVersion "0.5.4"
#ifndef AppSource
  #define AppSource "..\dist\SafeCode-0.5.4-win-x64"
#endif
#ifndef RuntimeSource
  #define RuntimeSource "..\.local\installer\MicrosoftEdgeWebView2RuntimeInstallerX64.exe"
#endif
#ifndef SetupOutput
  #define SetupOutput "..\dist"
#endif
[Setup]
AppId={{C219972F-04EC-4647-92E0-1F93DB8DDE29}
AppName=Safe Code
AppVersion={#AppVersion}
VersionInfoVersion=0.5.4.0
AppPublisher=Safe Code
DefaultDirName={localappdata}\Programs\Safe Code
DefaultGroupName=Safe Code
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.19041
OutputDir={#SetupOutput}
OutputBaseFilename=SafeCode-{#AppVersion}-Setup-x64
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\SafeCode.exe
SetupIconFile=..\assets\icons\safe-code-shortcut.ico
CloseApplications=yes
RestartApplications=no
[Languages]
Name: "chinesesimp"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"
[InstallDelete]
Type: files; Name: "{app}\Web\guide.html"
Type: files; Name: "{app}\Web\guide.js"
Type: files; Name: "{app}\Payloads\claude\linux-x64"
Type: files; Name: "{app}\Payloads\claude\linux-x64.json"
Type: files; Name: "{app}\licenses\Claude-Code.txt"
Type: dirifempty; Name: "{app}\Payloads\claude"
[Files]
Source: "{#AppSource}\*"; DestDir: "{app}"; Excludes: "\Payloads\claude\*,\Web\guide.html,\Web\guide.js,\licenses\Claude-Code.txt"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#RuntimeSource}"; DestDir: "{tmp}"; DestName: "WebView2-offline.exe"; Flags: deleteafterinstall
[Registry]
Root: HKCU; Subkey: "Software\Classes\safecode"; ValueType: string; ValueData: "URL:SafeCode"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\safecode"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKCU; Subkey: "Software\Classes\safecode\shell\open\command"; ValueType: string; ValueData: """{app}\SafeCode.exe"" --website-trial ""%1"""
[Icons]
Name: "{userdesktop}\Safe Code"; Filename: "{app}\SafeCode.exe"; IconFilename: "{app}\Icons\safe-code-shortcut.ico"; IconIndex: 0
Name: "{userprograms}\Safe Code"; Filename: "{app}\SafeCode.exe"; IconFilename: "{app}\Icons\safe-code-shortcut.ico"; IconIndex: 0
[Run]
Filename: "{tmp}\WebView2-offline.exe"; Parameters: "/silent /install"; Flags: waituntilterminated; Check: NeedsWebView
Filename: "{app}\SafeCode.exe"; Description: "启动 Safe Code"; Flags: nowait postinstall skipifsilent
[Code]
function NeedsWebView: Boolean;
var Version: String;
begin
  Result := not ((RegQueryStringValue(HKCU, 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Version) and (Version <> '') and (Version <> '0.0.0.0')) or
    (RegQueryStringValue(HKLM32, 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Version) and (Version <> '') and (Version <> '0.0.0.0')) or
    (RegQueryStringValue(HKLM64, 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Version) and (Version <> '') and (Version <> '0.0.0.0')));
end;
