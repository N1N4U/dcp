; Inno Setup script for DCP — Device Control Protocol (Windows AMD64 Setup Wizard)
#define AppName "DCP"
#define AppFullName "Device Control Protocol"
#define AppVersion "0.1.0"
#define AppPublisher "N1N4U"
#define AppURL "https://github.com/N1N4U/dcp"
#define AppExeName "dcp.exe"

[Setup]
AppId={{D6E9C7B2-7A4A-4C9C-9F3E-4B1C8A2D5E01}
AppName={#AppName}
AppVerName={#AppName} {#AppVersion}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
DefaultDirName={autopf}\DCP
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
CloseApplications=no
OutputDir=..\dist
OutputBaseFilename=dcp-windows-amd64-setup
SetupIconFile=..\desktop\icons\icon.ico
UninstallDisplayIcon={app}\icon.ico
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "addpath"; Description: "Add DCP to user PATH"; Flags: checkedonce
Name: "autostart"; Description: "Start DCP automatically when signing in to Windows"; Flags: checkedonce

[Files]
Source: "..\desktop\icons\icon.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\DCP"; Filename: "{app}\dcp-web.exe"; IconFilename: "{app}\icon.ico"
Name: "{group}\Uninstall DCP"; Filename: "{uninstallexe}"

[Registry]
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: addpath; Check: NeedsAddPath('{app}')
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "DCP"; ValueData: """{app}\dcp-web.exe"""; Tasks: autostart

[Run]
Filename: "powershell"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""$z = Join-Path $env:TEMP 'dcp-portable.zip'; Invoke-WebRequest -Uri 'https://github.com/N1N4U/dcp/releases/latest/download/dcp-windows-amd64-portable.zip' -OutFile $z -UseBasicParsing; Expand-Archive -Path $z -DestinationPath '{app}' -Force; Remove-Item $z -Force"""; Flags: runhidden waituntilterminated
Filename: "{app}\{#AppExeName}"; Parameters: "init --admin-port {code:GetAdminPort} --mcp-port {code:GetMcpPort} --tunnel {code:GetTunnelMode}"; Flags: runhidden waituntilterminated; Check: ConfigMissing
Filename: "{app}\dcp-web.exe"; Description: "Open DCP"; Flags: nowait postinstall skipifsilent
Filename: "{app}\dcp-web.exe"; Flags: nowait; Check: WizardSilent

[Code]
var
  ConfigPage: TInputQueryWizardPage;
  TunnelPage: TInputOptionWizardPage;

procedure InitializeWizard;
begin
  ConfigPage := CreateInputQueryPage(
    wpSelectTasks,
    'Network Ports',
    'Choose the local ports DCP will listen on.',
    'The Admin UI runs locally on port 5555. Your tunnel (Cloudflare or ngrok) points to the MCP port.'
  );
  ConfigPage.Add('Admin UI Port:', False);
  ConfigPage.Add('MCP + Auth Port:', False);
  ConfigPage.Values[0] := '5555';
  ConfigPage.Values[1] := '55555';

  TunnelPage := CreateInputOptionPage(
    ConfigPage.ID,
    'Tunnel Mode',
    'Select how AI clients will connect to DCP.',
    'You can switch modes or add tokens anytime later in the web dashboard.',
    True,
    False
  );
  TunnelPage.Add('Local / LAN only (no tunnel)');
  TunnelPage.Add('ngrok (optional static domain)');
  TunnelPage.Add('trycloudflare (Cloudflare Quick Tunnel — temp URL)');
  TunnelPage.Add('Cloudflared (permanent custom domain)');
  TunnelPage.SelectedValueIndex := 0;
end;

function GetAdminPort(Param: String): String;
begin
  Result := ConfigPage.Values[0];
end;

function GetMcpPort(Param: String): String;
begin
  Result := ConfigPage.Values[1];
end;

function GetTunnelMode(Param: String): String;
begin
  case TunnelPage.SelectedValueIndex of
    1: Result := 'ngrok';
    2: Result := 'cloudflare-quick';
    3: Result := 'cloudflare-named';
  else
    Result := 'local';
  end;
end;

function ConfigMissing(): Boolean;
begin
  Result := not FileExists(ExpandConstant('{userappdata}\dcp\config.toml'));
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  // Cleanly stop running DCP processes before replacing files so no popup ever appears.
  Exec(ExpandConstant('{cmd}'), '/C taskkill /F /IM dcp-web.exe /IM dcp.exe /IM dcp-desktop.exe /IM dcp-core.exe /IM cloudflared.exe /IM ngrok.exe >nul 2>&1', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(400);
  Result := '';
end;

function NeedsAddPath(Param: String): Boolean;
var
  OrigPath: String;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OrigPath) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Param + ';', ';' + OrigPath + ';') = 0;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
  Dlg: TSetupForm;
  Lbl: TNewStaticText;
  ChkData: TNewCheckBox;
  ChkCf: TNewCheckBox;
  ChkNgrok: TNewCheckBox;
  BtnOk: TNewButton;
  BtnCancel: TNewButton;
begin
  if CurUninstallStep = usUninstall then
  begin
    Exec(ExpandConstant('{cmd}'), '/C taskkill /F /IM dcp-web.exe /IM dcp.exe /IM cloudflared.exe /IM ngrok.exe >nul 2>&1', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    if not UninstallSilent then
    begin
      Dlg := CreateCustomForm(ScaleX(380), ScaleY(210), False, True);
      try
        Dlg.Caption := 'DCP Uninstall Options';
        Dlg.Position := poScreenCenter;

        Lbl := TNewStaticText.Create(Dlg);
        Lbl.Parent := Dlg;
        Lbl.Caption := 'Select any extra items you want to remove:';
        Lbl.Left := ScaleX(18);
        Lbl.Top := ScaleY(16);

        ChkData := TNewCheckBox.Create(Dlg);
        ChkData.Parent := Dlg;
        ChkData.Caption := 'Delete all DCP data (config, vault.enc, keys, logs)';
        ChkData.Left := ScaleX(18);
        ChkData.Top := ScaleY(48);
        ChkData.Width := ScaleX(340);

        ChkCf := TNewCheckBox.Create(Dlg);
        ChkCf.Parent := Dlg;
        ChkCf.Caption := 'Uninstall cloudflared (Cloudflared / trycloudflare)';
        ChkCf.Left := ScaleX(18);
        ChkCf.Top := ScaleY(78);
        ChkCf.Width := ScaleX(340);

        ChkNgrok := TNewCheckBox.Create(Dlg);
        ChkNgrok.Parent := Dlg;
        ChkNgrok.Caption := 'Uninstall ngrok';
        ChkNgrok.Left := ScaleX(18);
        ChkNgrok.Top := ScaleY(108);
        ChkNgrok.Width := ScaleX(340);

        BtnOk := TNewButton.Create(Dlg);
        BtnOk.Parent := Dlg;
        BtnOk.Caption := 'Uninstall';
        BtnOk.ModalResult := mrOk;
        BtnOk.Default := True;
        BtnOk.Left := ScaleX(196);
        BtnOk.Top := ScaleY(152);
        BtnOk.Width := ScaleX(80);

        BtnCancel := TNewButton.Create(Dlg);
        BtnCancel.Parent := Dlg;
        BtnCancel.Caption := 'Skip';
        BtnCancel.ModalResult := mrCancel;
        BtnCancel.Cancel := True;
        BtnCancel.Left := ScaleX(284);
        BtnCancel.Top := ScaleY(152);
        BtnCancel.Width := ScaleX(80);

        if Dlg.ShowModal = mrOk then
        begin
          if ChkData.Checked then
          begin
            DelTree(ExpandConstant('{userappdata}\dcp'), True, True, True);
            DelTree(ExpandConstant('{localappdata}\dcp'), True, True, True);
          end;
          if ChkCf.Checked then
            Exec(ExpandConstant('{cmd}'), '/C winget uninstall --id Cloudflare.cloudflared --silent >nul 2>&1', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
          if ChkNgrok.Checked then
            Exec(ExpandConstant('{cmd}'), '/C winget uninstall --id Ngrok.Ngrok --silent >nul 2>&1', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
        end;
      finally
        Dlg.Free;
      end;
    end;
  end;
end;
