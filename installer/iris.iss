; Iris setup: installs the desktop app and the engine service together.
; Built by installer/build.ps1, which stages the files and passes both defines:
;   ISCC /DAppVersion=0.4.0 /DStageDir=<staged layout> installer\iris.iss

#ifndef AppVersion
  #error Pass the version, e.g. /DAppVersion=0.4.0
#endif
#ifndef StageDir
  #error Pass the staged layout, e.g. /DStageDir=C:\temp\iris-stage
#endif

[Setup]
AppId={{C6B6CF83-45D4-42B5-804C-1EC10E10B518}
AppName=Iris
AppVersion={#AppVersion}
AppVerName=Iris {#AppVersion}
AppPublisher=greenjacketcoder
AppPublisherURL=https://github.com/greenjacketcoder/iris
AppSupportURL=https://github.com/greenjacketcoder/iris
AppUpdatesURL=https://github.com/greenjacketcoder/iris/releases
; the engine refuses to register a service outside Program Files, so the folder is fixed
DefaultDirName={autopf}\Iris
DisableDirPage=yes
AlwaysShowDirOnReadyPage=yes
DefaultGroupName=Iris
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
SetupIconFile=..\app\src-ceri\icons\icon.ico
UninstallDisplayIcon={app}\iris.exe
UninstallDisplayName=Iris
LicenseFile=..\LICENSE
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes
OutputDir=..\dist
OutputBaseFilename=Iris-Setup-{#AppVersion}

[Messages]
FinishedLabel=Setup has finished installing [name] on your computer.%n%nNew installations start in Notify mode. Updates keep your existing firewall mode and rules.
FinishedLabelNoIcons=Setup has finished installing [name] on your computer.%n%nNew installations start in Notify mode. Updates keep your existing firewall mode and rules.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#StageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs uninsrestartdelete

[Icons]
Name: "{autoprograms}\Iris"; Filename: "{app}\iris.exe"
Name: "{autodesktop}\Iris"; Filename: "{app}\iris.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\iris.exe"; Description: "Launch Iris"; Flags: postinstall nowait skipifsilent runasoriginaluser

[Code]
const
  ServiceName = 'IrisEngine';
  EngineStopSecs = 20;

var
  EngineWasStopped: Boolean;
  FilesInstalled: Boolean;

function Sc: String;
begin
  Result := ExpandConstant('{sys}\sc.exe');
end;

function EngineExe: String;
begin
  Result := ExpandConstant('{app}\engine\iris-engine.exe');
end;

function AppExe: String;
begin
  Result := ExpandConstant('{app}\iris.exe');
end;

function RunHidden(const FileName, Params: String): Integer;
var
  Code: Integer;
begin
  if not Exec(FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, Code) then
    Code := -1;
  Result := Code;
end;

function PsQuote(const S: String): String;
begin
  Result := S;
  StringChangeEx(Result, '''', '''''', True);
  Result := '''' + Result + '''';
end;

// give every process running Exe up to WaitSecs to exit on its own, then end
// it; true once none is left. after the service stops, iris-engine.exe can
// linger a few seconds and keep its files locked. a process whose path the
// query cannot read counts as ours when its name matches.
function EndProcess(const Exe: String; WaitSecs: Integer): Boolean;
var
  Script: String;
begin
  Script :=
    '$exe = ' + PsQuote(Exe) + '; $name = Split-Path $exe -Leaf; ' +
    'function Get-Ours { Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq $exe -or ($_.Name -eq $name -and -not $_.ExecutablePath) } }; ' +
    '$until = (Get-Date).AddSeconds(' + IntToStr(WaitSecs) + '); ' +
    'while ((Get-Ours) -and (Get-Date) -lt $until) { Start-Sleep -Milliseconds 300 }; ' +
    'Get-Ours | Invoke-CimMethod -MethodName Terminate | Out-Null; ' +
    '$until = (Get-Date).AddSeconds(5); ' +
    'while ((Get-Ours) -and (Get-Date) -lt $until) { Start-Sleep -Milliseconds 300 }; ' +
    'if (Get-Ours) { exit 1 }';
  Result := RunHidden(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' + Script + '"') = 0;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if RunHidden(Sc, 'query ' + ServiceName) = 0 then
  begin
    // a forced end below must not trip the restart-on-failure actions and
    // respawn the engine mid-copy; --install sets them again afterwards
    RunHidden(Sc, 'failure ' + ServiceName + ' reset= 0 actions= ""');
    RunHidden(Sc, 'stop ' + ServiceName);
    EngineWasStopped := True;
  end;
  if not EndProcess(EngineExe, EngineStopSecs) then
    Result := 'The Iris engine (iris-engine.exe) did not stop. Restart Windows and run setup again.'
  else if not EndProcess(AppExe, 0) then
    Result := 'Iris (iris.exe) is still running. Close it and run setup again.';
  // unload the packet driver so WinDivert64.sys can be replaced; a no-op when not loaded
  RunHidden(Sc, 'stop WinDivert');
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Code: Integer;
begin
  if CurStep <> ssPostInstall then
    Exit;
  FilesInstalled := True;
  // registers the service, or repoints an existing one at this build, and starts it
  Code := RunHidden(EngineExe, '--install');
  if Code <> 0 then
    SuppressibleMsgBox('The Iris engine service could not be installed (exit code ' + IntToStr(Code) + ').' + #13#10#13#10 +
      'Open Iris and it will offer to install the engine, or run "' + EngineExe + '" --install from an elevated prompt.',
      mbError, MB_OK, IDOK);
end;

procedure DeinitializeSetup;
begin
  // setup stopped the engine but was cancelled or failed before the new files
  // went in: bring the existing engine back (and its recovery settings)
  if EngineWasStopped and not FilesInstalled and FileExists(EngineExe) then
    RunHidden(EngineExe, '--install');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    EndProcess(AppExe, 0);
    // --uninstall removes the service and clears the filters; --clear-firewall
    // also covers a machine where the service was already gone, so no Iris
    // filter is left to block the network once the engine is deleted
    RunHidden(EngineExe, '--uninstall');
    Code := RunHidden(EngineExe, '--clear-firewall');
    if Code <> 0 then
      SuppressibleMsgBox('Iris could not confirm that all of its firewall filters were removed (exit code ' + IntToStr(Code) + '). ' +
        'If the network stays blocked, reinstall Iris and run "iris-engine.exe --clear-firewall" from an elevated prompt.',
        mbError, MB_OK, IDOK);
    EndProcess(EngineExe, EngineStopSecs);
    // the app's launch-at-login entry for the user running the uninstall
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'Iris');
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    if SuppressibleMsgBox('Also delete Iris data (rules, history, threat feeds and logs) from ' +
      ExpandConstant('{commonappdata}\Iris') + '?' + #13#10#13#10 + 'Keep it if you plan to install Iris again.',
      mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) = IDYES then
      DelTree(ExpandConstant('{commonappdata}\Iris'), True, True, True);
  end;
end;
