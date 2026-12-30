; The installer of the Windows app, for Inno Setup 6.7 or newer. installer.ps1 compiles it and
; passes Version, AppDir (the built app), ListFile, OutputDir and, for installer-test.ps1, Test.
;
; It installs for one account, without administrator rights. Inno Setup does not bring replaced
; files back when an installation fails, so the new files first go into a folder next to the old
; ones. When all of them are there they change places by renaming, and if a single one cannot, all
; go back. A file that runs can be renamed too, such as the connector a browser has started.

#ifdef Test
  #define Name "Rootvault (installer test)"
  #define Exe "rootvault-windows-test.exe"
  #define Id "{BC9B9EB1-3493-4A7A-AA32-8E2CBEF9EFF9}"
#else
  #define Name "Rootvault"
  #define Exe "rootvault-windows.exe"
  #define Id "{E745790E-351A-4583-A638-AEE1F4A5D918}"
#endif
#define List "installed-files.txt"
#define NewFolder ".rootvault-new"
#define OldFolder ".rootvault-old"

[Setup]
; App\Installation.cs knows it.
AppId={{#Id}
AppName={#Name}
AppVersion={#Version}
AppVerName={#Name} {#Version}
AppPublisher=Rootvault
AppPublisherURL=https://github.com/rootvaultapp/rootvault
UninstallDisplayName={#Name}
UninstallDisplayIcon={app}\{#Exe}
VersionInfoVersion={#Version}
VersionInfoDescription=Rootvault installer
VersionInfoCopyright=MIT License
DefaultDirName={localappdata}\Programs\{#Name}
PrivilegesRequired=lowest
; The app started at the end would inherit it, and could then not open a vault in a folder that is
; reached through a junction. It protects installers with more rights than the user, and this one has none.
RedirectionGuard=no
MinVersion=10.0.19041
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
SetupMutex={#Exe}-setup
; The code below does that: it lets the app lock and ask about unsaved changes.
CloseApplications=no
DisableWelcomePage=yes
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
WizardStyle=modern dynamic
SetupIconFile=App\rootvault.ico
Compression=lzma2/max
SolidCompression=yes
OutputDir={#OutputDir}
OutputBaseFilename=rootvault-setup-{#Version}

[Messages]
WizardSelectTasks=Install {#Name}
SelectTasksDesc=Version {#Version}, for your account only.
SelectTasksLabel2=Rootvault is in development, and no human has reviewed it. Do not make it the only place for your passwords.
FinishedHeadingLabel={#Name} is installed
FinishedLabelNoIcons=You find it in the Start menu.
FinishedLabel=You find it in the Start menu.
ClickFinish=
WinVersionTooLowError=Rootvault needs Windows 10, version 2004 or newer, or Windows 11.
OnlyOnTheseArchitectures=Rootvault needs a 64-bit Windows for Intel and AMD processors.
ConfirmUninstall=Remove %1 from your account?%n%nYour vaults stay on this computer.
UninstalledAll=%1 was removed.%n%nYour vaults are still on this computer, in the folder%n%LOCALAPPDATA%\rootvault%n%nIf you do not want to keep them, delete that folder in Explorer. Make sure before that you can still open your vaults on another device or with a paper backup.

[Tasks]
Name: desktop; Description: "Put an icon on the desktop"; Flags: unchecked

[Files]
Source: "{#AppDir}\*"; DestDir: "{app}\{#NewFolder}"; Flags: ignoreversion recursesubdirs uninsneveruninstall
; Has to stay the last one.
Source: "{#ListFile}"; DestDir: "{app}\{#NewFolder}"; DestName: "{#List}"; Flags: ignoreversion uninsneveruninstall; AfterInstall: PutInPlace

[Icons]
Name: "{userprograms}\{#Name}"; Filename: "{app}\{#Exe}"
Name: "{userdesktop}\{#Name}"; Filename: "{app}\{#Exe}"; Tasks: desktop

[Run]
Filename: "{app}\{#Exe}"; Description: "Start {#Name}"; Flags: nowait postinstall skipifsilent

[Code]
const
  StillOpen = 2; { Installation.CloseOthers }

var
  Sources, Targets: TStringList; { what was moved, in this order }
  Before: TStringList; { the files of the version that was there }
  Replaced: String; { the folder for them }
  InPlace, Done, Failed: Boolean;

{ The app itself starts this setup for an update. }
function IsUpdate: Boolean;
begin
  Result := ExpandConstant('{param:UPDATE|0}') = '1';
end;

{ Lines of the list of files. Nothing outside of the app's folder, whatever the list says. }
function ReadList(const Name: String): TStringList;
var
  Lines: TArrayOfString;
  I: Integer;
begin
  Result := TStringList.Create;
  if not LoadStringsFromFile(Name, Lines) then
    exit;
  for I := 0 to GetArrayLength(Lines) - 1 do
    if (Lines[I] <> '') and (Lines[I][1] <> '\') and (Pos('..', Lines[I]) = 0) and (Pos(':', Lines[I]) = 0) and (Pos('/', Lines[I]) = 0) then
      Result.Add(Lines[I]);
end;

{ The folders of these files that are empty now, the inner ones first. }
procedure RemoveEmptyFolders(const Root: String; Names: TStringList);
var
  I: Integer;
  Folder: String;
begin
  for I := 0 to Names.Count - 1 do
  begin
    Folder := ExtractFileDir(Names[I]);
    while Folder <> '' do
    begin
      RemoveDir(Root + '\' + Folder);
      Folder := ExtractFileDir(Folder);
    end;
  end;
end;

{ A virus scanner may hold a new file for a moment. }
function Move(const Source, Target: String): Boolean;
var
  Attempt: Integer;
begin
  Result := False;
  if ForceDirectories(ExtractFileDir(Target)) then
    for Attempt := 1 to 20 do
    begin
      Result := RenameFile(Source, Target);
      if Result then
      begin
        Sources.Add(Source);
        Targets.Add(Target);
        exit;
      end;
      Sleep(250);
    end;
  Log('Could not move ' + Source + ' to ' + Target);
end;

procedure PutBack;
var
  I: Integer;
  NewFolder: String;
begin
  NewFolder := ExpandConstant('{app}\{#NewFolder}\');
  for I := Sources.Count - 1 downto 0 do
    if Pos(NewFolder, Sources[I]) = 1 then
      DeleteFile(Targets[I])
    else
      RenameFile(Targets[I], Sources[I]);
  Sources.Clear;
  Targets.Clear;
  InPlace := False;
  { Only what is empty: whatever could not go back is still there. }
  RemoveEmptyFolders(Replaced, Before);
  RemoveDir(Replaced);
  RemoveDir(ExtractFileDir(Replaced));
end;

function MoveAll: Boolean;
var
  App, New: String;
  Names: TStringList;
  I, Number: Integer;
begin
  Result := False;
  App := ExpandConstant('{app}');
  New := App + '\{#NewFolder}';
  { What a browser still used at the last update may still be there. }
  Number := 1;
  while DirExists(App + '\{#OldFolder}\' + IntToStr(Number)) do
    Number := Number + 1;
  Replaced := App + '\{#OldFolder}\' + IntToStr(Number);
  Before := ReadList(App + '\{#List}');
  for I := 0 to Before.Count - 1 do
    if FileExists(App + '\' + Before[I]) and not Move(App + '\' + Before[I], Replaced + '\' + Before[I]) then
      exit;
  Names := ReadList(New + '\{#List}');
  for I := 0 to Names.Count - 1 do
  begin
    if FileExists(App + '\' + Names[I]) and not Move(App + '\' + Names[I], Replaced + '\' + Names[I]) then
      exit;
    if not Move(New + '\' + Names[I], App + '\' + Names[I]) then
      exit;
  end;
  Result := True;
end;

procedure PutInPlace;
begin
  Sources := TStringList.Create;
  Targets := TStringList.Create;
  InPlace := True;
  if MoveAll then
    exit;
  PutBack;
  SuppressibleMsgBox('A file of Rootvault could not be replaced. Another program may be using it.' + #13#10#13#10 + 'Nothing was changed. Try it again later, or after a restart of Windows.', mbCriticalError, MB_OK, IDOK);
  { An exception here would only be logged, and Setup would go on. As if the user had cancelled, it
    takes everything back. It does not listen to a window that is hidden (/VERYSILENT). }
  Failed := True;
  WizardForm.Visible := True;
  WizardForm.Close;
end;

procedure CancelButtonClick(Page: Integer; var Cancel, Confirm: Boolean);
begin
  if Failed then
    Confirm := False;
end;

{ Setup would call it "Next", but nothing else comes before the installation. }
procedure CurPageChanged(Page: Integer);
begin
  if Page = wpSelectTasks then
    WizardForm.NextButton.Caption := SetupMessage(msgButtonInstall);
end;

procedure CurStepChanged(Step: TSetupStep);
begin
  if (Step <> ssPostInstall) or Failed then
    exit;
  Done := True;
  RemoveEmptyFolders(ExpandConstant('{app}'), Before);
  DelTree(ExpandConstant('{app}\{#NewFolder}'), True, True, True);
  { What an installer left that was killed. }
  DelTree(ExpandConstant('{app}\is-*.tmp'), False, True, False);
  { What is in use stays. The app and the next installation try it again. }
  DelTree(ExpandConstant('{app}\{#OldFolder}'), True, True, True);
end;

{ True when no Rootvault runs from this folder any more. }
function CloseApp: Boolean;
var
  Code: Integer;
begin
  Code := 0;
  if FileExists(ExpandConstant('{app}\{#Exe}')) then
    Exec(ExpandConstant('{app}\{#Exe}'), '--close', '', SW_SHOWNORMAL, ewWaitUntilTerminated, Code);
  Result := Code <> StillOpen;
end;

const
  OpenText = 'Rootvault is still open. It may be asking you about unsaved changes.';

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  while not CloseApp do
    if WizardSilent or (MsgBox(OpenText + #13#10#13#10 + 'Close it, then try again.', mbInformation, MB_RETRYCANCEL) <> IDRETRY) then
    begin
      Result := OpenText + ' Nothing was changed.';
      exit;
    end;
end;

procedure DeinitializeSetup;
var
  Code: Integer;
  Argument: String;
begin
  { Something failed or was cancelled after the files changed places. }
  if InPlace and not Done then
    PutBack;
  if not Done then
    try
      { The files of a version that was not installed. }
      DelTree(ExpandConstant('{app}\{#NewFolder}'), True, True, True);
      RemoveDir(ExpandConstant('{app}'));
    except
      { It ended before it knew the folder. }
    end;
  if not IsUpdate then
    exit;
  if Done then
    Argument := '--updated'
  else
    Argument := '--update-failed';
  try
    Exec(ExpandConstant('{app}\{#Exe}'), Argument, '', SW_SHOWNORMAL, ewNoWait, Code);
  except
    { The same. }
  end;
end;

procedure CurUninstallStepChanged(Step: TUninstallStep);
var
  App: String;
  Names: TStringList;
  Code, I: Integer;
begin
  if Step = usAppMutexCheck then
    while not CloseApp do
      if UninstallSilent or (MsgBox(OpenText + #13#10#13#10 + 'Close it, then try again.', mbInformation, MB_RETRYCANCEL) <> IDRETRY) then
        Abort;
  if Step <> usUninstall then
    exit;
  App := ExpandConstant('{app}');
  { What the app left in the registry and at Windows Hello. }
  Exec(App + '\{#Exe}', '--uninstall', '', SW_SHOWNORMAL, ewWaitUntilTerminated, Code);
  Names := ReadList(App + '\{#List}');
  for I := 0 to Names.Count - 1 do
    DeleteFile(App + '\' + Names[I]);
  RemoveEmptyFolders(App, Names);
  DelTree(App + '\{#NewFolder}', True, True, True);
  DelTree(App + '\{#OldFolder}', True, True, True);
end;
