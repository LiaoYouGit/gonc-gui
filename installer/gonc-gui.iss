; Inno Setup 6 script for gonc-gui (Gonc Transfer) Windows installer.
; Compile:  ISCC /DMyAppVersion="1.3.8" installer\gonc-gui.iss
; Encoding: UTF-8 with BOM (Chinese [Messages] below).
; NOTE: Languages\ChineseSimplified.isl is not bundled with Inno Setup 6, so
; there is no [Languages] section — the Chinese [Messages] overrides below
; cover every screen the wizard shows.

#ifndef MyAppVersion
#define MyAppVersion "1.3.8"
#endif

#define MyAppName "gonc-gui"
#define MyAppTitle "Gonc Transfer"

[Setup]
AppId={{7D2B3F62-8A4C-4E1D-9B5A-3C6E8F1A2D90}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} version {#MyAppVersion}
DefaultDirName={autopf}\gonc-gui
AppendDefaultDirName=no
DisableDirPage=no
DefaultGroupName=Gonc Transfer
UninstallDisplayIcon={app}\gonc-gui.exe
OutputDir=..\bin
OutputBaseFilename=gonc-gui-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
ArchitecturesInstallIn64BitMode=x64compatible
ArchitecturesAllowed=x64compatible
UsedUserAreasWarning=no
ShowLanguageDialog=no

[Files]
Source: "..\build\bin\gonc-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
; The VPN tunnel engine loads the Wintun driver DLL from the application
; directory at runtime; without it VPN client mode fails to start.
Source: "..\wintun\bin\amd64\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked
Name: "autostart"; Description: "开机自动启动 Gonc Transfer"; Flags: unchecked

[Icons]
Name: "{group}\Gonc Transfer"; Filename: "{app}\gonc-gui.exe"
Name: "{group}\卸载 Gonc Transfer"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Gonc Transfer"; Filename: "{app}\gonc-gui.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "GoncTransfer"; ValueData: """{app}\gonc-gui.exe"""; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\gonc-gui.exe"; Description: "{cm:LaunchProgram,Gonc Transfer}"; Flags: nowait postinstall skipifsilent unchecked

[UninstallRun]
RunOnceId: "KillApp"; Filename: "{cmd}"; Parameters: "/C taskkill /F /IM gonc-gui.exe"; Flags: runhidden

[Messages]
; IMPORTANT: the title bar message is the ONLY key that uses %1 ([name] is
; not expanded here); every other body message must use [name]/[name/ver].
SetupWindowTitle=%1 安装程序
; The bold page captions come from the Wizard* messages (not Select*Desc).
WizardSelectDir=选择安装位置
WizardSelectTasks=选择附加任务
WizardReady=准备安装
WizardPreparing=正在准备安装
WizardInstalling=正在安装
WizardUninstalling=卸载状态
WelcomeLabel1=欢迎使用 [name] 安装向导
WelcomeLabel2=这将安装 [name/ver] 到你的电脑。建议关闭其他应用后再继续。%n%n点击“下一步”继续。
SelectDirDesc=安装位置
SelectDirLabel3=安装程序将把 [name] 安装到以下文件夹。
SelectDirLabel4=点击“下一步”继续。点击“浏览”选择其他文件夹。
SelectDirBrowseLabel=继续之前请确认安装位置正确：
ButtonBrowse=浏览(&B)...
ButtonWizardBrowse=浏览(&B)...
ButtonYes=是(&Y)
ButtonNo=否(&N)
SelectTasksDesc=附加任务
SelectTasksLabel2=选择安装程序要执行的附加任务：
ReadyLabel1=准备安装
ReadyLabel2a=安装向导已准备好，将开始安装 [name] 到你的电脑。
ReadyLabel2b=确认安装位置正确，点击“安装”继续。
ReadyLabelTask=附加任务：
DiskSpaceMBLabel=至少需要 [mb] MB 的可用磁盘空间
InstallingLabel=正在安装 [name]，请稍候…
FinishedHeadingLabel=[name] 安装完成
FinishedLabelNoIcons=[name/ver] 已安装到你的电脑。%n%n点击“完成”关闭安装向导。
FinishedLabel=[name/ver] 已安装到你的电脑。%n%n点击“完成”关闭安装向导。
ClickFinish=点击“完成”结束安装。
ButtonBack=上一步(&B)
ButtonNext=下一步(&N) >
ButtonInstall=安装(&I)
ButtonCancel=取消
ButtonFinish=完成(&F)
StatusClosingApplications=正在关闭应用程序…
ExitSetupTitle=退出安装
ExitSetupMessage=安装尚未完成。现在退出安装程序吗？
UninstallAppTitle=卸载 [name]
UninstallAppFullTitle=卸载 [name]
UninstallStatusLabel=正在卸载 [name]，请稍候…

[CustomMessages]
CreateDesktopIcon=创建桌面快捷方式(&D)
