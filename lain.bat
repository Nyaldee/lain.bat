@echo off
chcp 65001 >nul
title lain.bat & Color 03
mode con cols=90 lines=35

:: ==============================================================================
:: SOMMAIRE : cherche le libellé avec Ctrl+F (ex. ":TimerResolution").
:: ==============================================================================
::   Constantes, puis démarrage : droits, réseau, avertissement
::   :Main_menu .............. menu principal
::   Préparation
::   [01] :RestorePoint ...... point de restauration
::   Système
::   [02] :SystemConfig ...... réglages du système
::   [03] :PowerPlan ......... plan d'alimentation
::   [04] :Services_menu ..... services inutiles
::   [05] :WindowsUpdate ..... Windows Update
::   Logiciels
::   [06] :Runtimes .......... runtimes et frameworks
::   [07] :TimerResolution ... service Timer Resolution
::   Matériel et réseau
::   [08] :NVIDIA_menu ....... réglages NVIDIA
::   [09] :Network ........... réglages réseau
::   [10] :Bluetooth ......... Bluetooth
::   [11] :Wifi .............. Wi-Fi
::   Confidentialité
::   [12] :SmartScreen ....... SmartScreen et Edge
::   [13] :SpyBlock .......... blocage du pistage
::   Outils
::   [14] :Misc_menu ......... divers
::   [15] :Check_menu ........ vérification des réglages de Windows
::   [16] :Dev_menu .......... outils de développement
::   Sous-routines ........... saisie : :ReadMenuChoice, :AskChoice, :InvalidChoice, :Done
::                             console : :Ansi, :Utf8
::                             téléchargement : :FetchOnly, :FetchRunDelete, :FetchReplace
::                             système : :ServiceDisable, :ServiceEnable, :FileDisable,
::                             :FileRestore, :RemoveTimerServices, :AnselSet
::                             état des outils : :DevCheck, :DevCheckFile, :DevLine
:: ==============================================================================

:: --- CONSTANTES : scripts et réglages du dépôt lain.bat -----------------------
set "CALL_URL=https://github.com/Nyaldee/lain.bat/raw/main/call"
set "URL_TWEAKS_REG=%CALL_URL%/Tweaks.reg"
set "URL_NETWORK=%CALL_URL%/Network.bat"
set "URL_NETWORK_RESET=%CALL_URL%/NetworkReset.bat"
set "URL_POWERPLAN=%CALL_URL%/PowerPlan.bat"
set "URL_TWEAKS_BATTERY=%CALL_URL%/TweaksBattery.bat"
set "URL_DISABLE_SERVICES=%CALL_URL%/DisableServices.bat"
set "URL_RESTORE_SERVICES=%CALL_URL%/RestoreServices.bat"
set "URL_HOSTS_ADD=%CALL_URL%/CustomHostsAdd.bat"
set "URL_HOSTS_REMOVE=%CALL_URL%/CustomHostsRemove.bat"
set "URL_HOSTS_LIST=%CALL_URL%/BlockedHosts.txt"
set "URL_FIREWALL_ADD=%CALL_URL%/FirewallRulesAdd.bat"
set "URL_FIREWALL_REMOVE=%CALL_URL%/FirewallRulesRemove.bat"
set "URL_IP_LIST=%CALL_URL%/BlockedIPs.txt"
set "URL_NVIDIA_BASE_PROFILE=%CALL_URL%/NvidiaBaseProfile.nip"
set "URL_LIBREWOLF_REGISTER=%CALL_URL%/LibreWolfRegister.bat"
set "URL_SAGESET_REG=%CALL_URL%/sageset.reg"
set "URL_STORE_INSTALL=%CALL_URL%/StoreInstall.ps1"

:: --- CONSTANTES : outils de la release "tools" du dépôt ----------------------
set "RELEASES_URL=https://github.com/Nyaldee/lain.bat/releases/download/tools"
set "URL_NVCLEANSTALL=%RELEASES_URL%/NVCleanstall.exe"
set "URL_NVIDIA_PROFILE_INSPECTOR=%RELEASES_URL%/nvidiaProfileInspector.exe"
set "URL_MSI_UTIL=%RELEASES_URL%/MSI_util_v3.exe"
set "URL_TIMER_RESOLUTION=%RELEASES_URL%/timer_resolution.exe"

:: --- CONSTANTES : site ------------------------------------------------------
set "URL_WEBSITE=https://nyaruhodo.com"

:: --- CONSTANTES : services Windows ------------------------------------------
set "SVC_BLUETOOTH=bthserv"
set "SVC_BLUETOOTH_AUDIO=BTAGService"
set "SVC_WIFI=WlanSvc"
set "SVC_TIMER_RESOLUTION=TimerResolution"
set "SVC_TIMER_RESOLUTION_OLD=STR"
set "SVC_WIN_UPDATE_ORCHESTRATOR=UsoSvc"
set "SVC_WIN_UPDATE_AGENT=wuauserv"
set "SVC_WAAS_MEDIC=WaaSMedicSvc"
set "SVC_CLIENT_LICENSE=ClipSVC"

:: --- CONSTANTES : applications du Microsoft Store (identifiants produit) ------
set "STORE_ID_VP9=9N4D0MSMP0PT"
set "STORE_ID_AV1=9MVZQVXJBQ9V"

:: --- CONSTANTES : fichiers système mis hors service (renommés en .bak) -------
set "FILE_SMARTSCREEN=%SystemRoot%\System32\smartscreen.exe"
set "FILE_WUAUENG=%SystemRoot%\System32\wuaueng.dll"
set "FILE_WAASMEDIC=%SystemRoot%\System32\WaasMedicSvc.dll"

:: --- CONSTANTES : identifiants (CLSID / GUID) -------------------------------
set "CLSID_CLASSIC_CONTEXT_MENU={86ca1aa0-34aa-4e8b-a509-50c905bae2a2}"
set "GUID_SCHEME_BALANCED=381b4222-f694-41f0-9685-ff5bb260df2e"
set "GUID_SCHEME_CUSTOM=77777777-7777-7777-7777-777777777777"
set "GUID_SCHEME_POWER_SAVER=a1841308-3541-4fab-bc81-f71556f20b4a"
set "GUID_SCHEME_HIGH_PERFORMANCE=8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
set "GUID_SCHEME_ULTIMATE_PERFORMANCE=e9a42b02-d5df-448d-aa00-03f14749eb61"

:: --- CONSTANTES : dossiers ---------------------------------------------------
set "TEMP_DIR=%Temp%\TheWired"
set "DIR_TIMER_RESOLUTION=%ProgramFiles%\Timer Resolution"
:: État gardé d'un lancement à l'autre (%Temp% peut être vidé au redémarrage).
set "DIR_STATE=%ProgramData%\TheWired"
set "FILE_CLIPSVC_REENABLED=%DIR_STATE%\ClipSVC.reenabled"

:: --- DÉMARRAGE : droits, réseau, avertissement --------------------------------
echo [ INITIALIZATION ]
echo ══════════════════════════════════════════════════════════════════════════════════════════
:: fltmc ne répond qu'à un administrateur.
fltmc >nul 2>&1
if errorlevel 1 (
    echo [!] ROOT ACCESS REQUIRED / ACCÈS ROOT REQUIS.
    pause
    exit /b
) else (
    echo [OK] ROOT ACCESS GRANTED / ACCÈS ROOT VALIDÉ.
)

:: Teste l'hôte réellement utilisé par le script (curl/HTTPS), pas juste l'ICMP :
:: un ping peut être bloqué sans casser HTTPS, et inversement un DNS cassé
:: n'empêcherait pas un ping vers une IP brute de réussir.
curl -s -o NUL --max-time 5 -I "https://github.com" >nul 2>&1
if errorlevel 1 (
    echo [!] NO NETWORK SIGNAL / SIGNAL RÉSEAU INEXISTANT.
    pause
    exit /b
) else (
    echo [OK] NETWORK LINK ESTABLISHED / SIGNAL RÉSEAU ACTIF.
    timeout /t 3 >nul
)
cls
echo.⠄⠄⠄⠄⢠⣿⣿⣿⣿⣿⢻⣿⣿⣿⣿⣿⣿⣿⣿⣯⢻⣿⣿⣿⣿⣆⠄⠄⠄
echo.⠄⠄⣼⢀⣿⣿⣿⣿⣏⡏⠄⠹⣿⣿⣿⣿⣿⣿⣿⣿⣧⢻⣿⣿⣿⣿⡆⠄⠄
echo.⠄⠄⡟⣼⣿⣿⣿⣿⣿⠄⠄⠄⠈⠻⣿⣿⣿⣿⣿⣿⣿⣇⢻⣿⣿⣿⣿⠄⠄     __      __          __          __ 
echo.⠄⢰⠃⣿⣿⠿⣿⣿⣿⠄⠄⠄⠄⠄⠄⠙⠿⣿⣿⣿⣿⣿⠄⢿⣿⣿⣿⡄⠄    / /___ _/_/___      / /_  ____ _/ /_
echo.⠄⢸⢠⣿⣿⣧⡙⣿⣿⡆⠄⠄⠄⠄⠄⠄⠄⠈⠛⢿⣿⣿⡇⠸⣿⡿⣸⡇⠄   / / __ `/ / __ \    / __ \/ __ `/ __/
echo.⠄⠈⡆⣿⣿⣿⣿⣦⡙⠳⠄⠄⠄⠄⠄⠄⢀⣠⣤⣀⣈⠙⠃⠄⠿⢇⣿⡇⠄  / / /_/ / / / / /__ / /_/ / /_/ / /_  
echo.⠄⠄⡇⢿⣿⣿⣿⣿⡇⠄⠄⠄⠄⠄⣠⣶⣿⣿⣿⣿⣿⣿⣷⣆⡀⣼⣿⡇⠄ /_/\__,_/_/_/ /_//_//_.___/\__,_/\__/  
echo.⠄⠄⢹⡘⣿⣿⣿⢿⣷⡀⠄⢀⣴⣾⣟⠉⠉⠉⠉⣽⣿⣿⣿⣿⠇⢹⣿⠃⠄ 
echo.⠄⠄⠄⢷⡘⢿⣿⣎⢻⣷⠰⣿⣿⣿⣿⣦⣀⣀⣴⣿⣿⣿⠟⢫⡾⢸⡟⠄.  🇳🇾🇦🇱🇩🇪🇪 🇴🇵🇹🇮🇲🇮🇿🇪🇷
echo.⠄⠄⠄⠄⠻⣦⡙⠿⣧⠙⢷⠙⠻⠿⢿⡿⠿⠿⠛⠋⠉⠄⠂⠘⠁⠞⠄⠄⠄
echo.⠄⠄⠄⠄⠄⠈⠙⠑⣠⣤⣴⡖⠄⠿⣋⣉⣉⡁⠄⢾⣦⠄⠄⠄⠄⠄⠄⠄⠄
echo.
echo Use at your own risk, without any warranty.
echo Back up your files and create a restore point first.
echo Utilisation à vos propres risques, sans aucune garantie.
echo Sauvegardez vos fichiers et créez d'abord un point de restauration.
echo ══════════════════════════════════════════════════════════════════════════════════════════
echo Recommended BIOS settings / Réglages du BIOS conseillés :
echo  ► ENABLE  : Resizable BAR / Above 4G Decoding, Precision Boost Overdrive,
echo              EXPO/XMP profile, L1/L2 Prefetcher, CPPC / CPPC Preferred Cores, SMT
echo  ► DISABLE : Integrated Graphics, SVM/VMX (virtualization), driver software installers,
echo              CSM, Fast Boot, High Precision Event Timer (optional)
echo  ► LEAVE AS IS : Global C-state Control, ACPI _CST C1 Declaration
echo.
choice /C AR /N /M "══════════════════════════════════['A'ccept / 'R'eject]═══════════════════════════════════"
if errorlevel 2 exit /b
goto Main_menu

:: --- MENU PRINCIPAL -----------------------------------------------------------
:Main_menu
cls
echo ╔══════════════════════════════════════════════════════════════╗
echo ║                                                              ║
echo ║      ✦ lain.bat menu ✦   [ 12/05/26 ]                        ║
echo ║                                                              ║
echo ╚══════════════════════════════════════════════════════════════╝
echo.
echo   ── Preparation / Préparation
echo   [01] ⚡ Create a restore point / Créer un point de restauration
echo   ── System / Système
echo   [02] ⚡ System settings, restart needed / Réglages du système, redémarrage requis
echo   [03] ⚡ Power plan / Plan d'alimentation
echo   [04] ⚡ Disable unnecessary services / Désactiver les services inutiles ►
echo   [05] ⚡ Disable Windows Update / Désactiver Windows Update
echo   ── Software / Logiciels
echo   [06] ⚡ Install runtimes and frameworks / Installer les runtimes et frameworks
echo   [07] ⚡ Timer Resolution service / Service Timer Resolution
echo   ── Hardware and network / Matériel et réseau
echo   [08] ⚡ NVIDIA settings / Réglages NVIDIA ►
echo   [09] ⚡ Network settings / Réglages réseau
echo   [10] ⚡ Disable Bluetooth / Désactiver le Bluetooth
echo   [11] ⚡ Disable Wi-Fi / Désactiver le Wi-Fi
echo   ── Privacy / Confidentialité
echo   [12] ⚡ Disable SmartScreen and block Edge / Désactiver SmartScreen et bloquer Edge
echo   [13] ⚡ Block tracking / Bloquer le pistage
echo   ── Tools / Outils
echo   [14] ⚡ Miscellaneous / Divers ►
echo   [15] ⚡ Check Windows settings / Vérifier les réglages de Windows ►
echo   [16] ⚡ Developer tools / Outils de développement ►
echo.
echo   [Q]  Quit / Quitter
echo.
call :ReadMenuChoice

for %%c in (q quit exit) do if /i "%RESPONSE%"=="%%c" exit /b
if "%RESPONSE%"=="1"  goto RestorePoint
if "%RESPONSE%"=="2"  goto SystemConfig
if "%RESPONSE%"=="3"  goto PowerPlan
if "%RESPONSE%"=="4"  goto Services_menu
if "%RESPONSE%"=="5"  goto WindowsUpdate
if "%RESPONSE%"=="6"  goto Runtimes
if "%RESPONSE%"=="7"  goto TimerResolution
if "%RESPONSE%"=="8"  goto NVIDIA_menu
if "%RESPONSE%"=="9"  goto Network
if "%RESPONSE%"=="10" goto Bluetooth
if "%RESPONSE%"=="11" goto Wifi
if "%RESPONSE%"=="12" goto SmartScreen
if "%RESPONSE%"=="13" goto SpyBlock
if "%RESPONSE%"=="14" goto Misc_menu
if "%RESPONSE%"=="15" goto Check_menu
if "%RESPONSE%"=="16" goto Dev_menu
call :InvalidChoice
goto Main_menu

:: --- [01] Point de restauration ----------------------------------------------
:: Active le service VSS, puis ouvre la Protection du système pour créer le point.
:RestorePoint
net start "VSS" /y >nul 2>&1
sc config "SENS" start= demand >nul 2>&1
"%SystemRoot%\System32\SystemPropertiesProtection.exe"
goto Main_menu

:: --- [02] Réglages du système ------------------------------------------------
:: Sauvegarde le registre sur le bureau, règle le démarrage (bcdedit), retire des
:: fonctionnalités Windows, importe Tweaks.reg, ferme des processus au démarrage,
:: désactive des périphériques inutiles et vide les journaux. "V" liste les changements.
:SystemConfig
echo. Apply the system settings?
echo. Appliquer les réglages du système ?
call :AskChoice "['Y'es/'N'o/'V'iew changes] :" YNV

if /i "%RESPONSE%"=="n" goto Main_menu
if /i "%RESPONSE%"=="y" goto SystemConfig_Apply
if /i "%RESPONSE%"=="v" goto SystemConfig_View

:SystemConfig_Apply
echo [ INITIALIZATION ] Please wait... The registry is first backed up to the desktop.
echo [ INITIALIZATION ] Then restart the PC and run the tool again.

:: Sauvegarde du registre : les trois ruches réunies en un seul fichier sur le bureau.
for %%h in (HKLM HKCU HKCR) do reg export %%h "%Temp%\Temp_%%h.reg" /y >nul 2>&1
copy /b "%Temp%\Temp_HKLM.reg" + "%Temp%\Temp_HKCU.reg" + "%Temp%\Temp_HKCR.reg" "%USERPROFILE%\Desktop\Backup_Registry.reg" >nul 2>&1
del "%Temp%\Temp_HKLM.reg" "%Temp%\Temp_HKCU.reg" "%Temp%\Temp_HKCR.reg" >nul 2>&1

:: Démarrage et minuteries.
bcdedit /set quietboot              Yes      >nul 2>&1
bcdedit /set bootuxdisabled         On       >nul 2>&1
bcdedit /set tscsyncpolicy          enhanced >nul 2>&1
bcdedit /set uselegacyapicmode      No       >nul 2>&1
bcdedit /set usephysicaldestination No       >nul 2>&1
bcdedit /set disabledynamictick     Yes      >nul 2>&1
bcdedit /deletevalue useplatformclock >nul 2>&1
bcdedit /deletevalue useplatformtick  >nul 2>&1
:: Non appliqués :
:: bcdedit /set spectremitigation disabled
:: bcdedit /set mitigations off
:: bcdedit /set usefirmwarepcisettings false

:: Fonctionnalités Windows retirées.
for %%f in (
    Windows-Defender-ApplicationGuard
    VirtualMachinePlatform
    HypervisorPlatform
    MicrosoftWindowsPowerShellV2Root
    SMB1Protocol
    WorkFolders-Client
    MediaPlayback
    Printing-XPSServices-Features
    Printing-PrintToPDFServices-Features
    Printing-Foundation-Features
    Microsoft-Hyper-V-All
) do dism /online /Disable-Feature /FeatureName:"%%f" /Quiet /NoRestart >nul 2>&1

:: Compteurs de performance reconstruits.
lodctr /r >nul 2>&1 && lodctr /r >nul 2>&1

:: Réglages du registre (voir "V" pour la liste).
call :FetchOnly "%URL_TWEAKS_REG%" "Tweaks.reg" "%Temp%"
if not errorlevel 1 (
    reg import "%Temp%\Tweaks.reg" >nul 2>&1
    del "%Temp%\Tweaks.reg" >nul 2>&1
)
reg add "HKCR\CLSID\{679f85cb-0220-4080-b29b-5540cc05aab6}\ShellFolder" /v "Attributes" /t REG_DWORD /d "2689597440" /f >nul 2>&1
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v "TaskbarDa" /t REG_DWORD /d 0 /f >nul 2>&1

:: Script de démarrage qui ferme les processus qui reviennent seuls.
(
    echo @echo off
    echo timeout /t 5 /nobreak ^>nul
    for %%p in (
        AppActions CompatTelRunner crashpad_handler CrossDeviceResume CrossDeviceService
        MicrosoftEdgeUpdate smartscreen SoftLandingTask UserOOBEBroker WidgetBoard WidgetService
    ) do echo taskkill /F /IM %%p.exe ^>nul 2^>nul
    echo exit
) > "%AppData%\Microsoft\Windows\Start Menu\Programs\Startup\taskkill.bat"

:: Scripts PowerShell : ouverts par PowerShell, et autorisés.
:: %%1 : le fichier ouvert, écrit tel quel dans l'association (%1 serait remplacé
:: par le premier argument de ce script).
assoc .ps1=Microsoft.PowerShellScript.1 >nul
ftype Microsoft.PowerShellScript.1="%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -File "%%1" >nul
call :Ansi
powershell -Command "Set-ExecutionPolicy -ExecutionPolicy Unrestricted -Force"

:: Périphériques inutiles désactivés, et plus de mise en veille des périphériques.
powershell -Command ^
 "$names = 'Remote Desktop Device Redirector Bus*', 'Composite Bus Enumerator*', 'High precision event timer*'," ^
 "  'Microsoft Hyper-V Virtualization Infrastructure Driver*', 'Microsoft Virtual Drive Enumerator*'," ^
 "  'NDIS Virtual Network Adapter Enumerator*', 'Numeric data processor*', 'SM Bus Controller*'," ^
 "  'Microsoft GS Wavetable Synth*', 'System speaker*', 'System timer*', 'UMBus Root Bus Enumerator*';" ^
 "Get-PnpDevice | Where-Object { $name = $_.FriendlyName; $names | Where-Object { $name -like $_ } } |" ^
 "  Disable-PnpDevice -Confirm:$false -ErrorAction SilentlyContinue | Out-Null"
powershell -Command "Get-WmiObject MSPower_DeviceEnable -Namespace root\wmi | ForEach-Object { $_.enable = $false; $_.psbase.put() } > $null"
call :Utf8

:: Journaux d'événements vidés.
for %%l in (Application Security Setup System) do wevtutil cl %%l >nul 2>&1
call :Done
goto Main_menu

:SystemConfig_View
mode con cols=90 lines=60
cls
echo. The registry is first saved to the desktop (Backup_Registry.reg).
echo.
echo. • Boot: no logo or animation, enhanced TSC sync, no dynamic tick, no forced HPET.
echo. • Windows features removed: Application Guard, Hyper-V and virtualization
echo.   platforms, PowerShell 2.0, SMB1, Work Folders, Media Playback, XPS and PDF printing.
echo. • Devices disabled: HPET, system timer and speaker, SM Bus, virtual buses and
echo.   enumerators, GS Wavetable Synth; no device is put to sleep to save power.
echo. • At logon, processes that come back by themselves are closed (widgets, Edge
echo.   update, telemetry, Cross Device). Event logs are cleared.
echo. • .ps1 scripts open with PowerShell and are allowed to run.
echo.
echo. Registry (Tweaks.reg):
echo. • Performance: fewer visual effects, foreground priority, game tasks first, GPU
echo.   scheduling (HAGS) and shader cache, no memory integrity, global timer resolution,
echo.   no Prefetcher, startup delay, background apps or automatic maintenance.
echo. • Power: cores never parked, no power throttling, hibernation or fast startup;
echo.   Sleep and Lock removed from the Start menu.
echo. • Games: Game Mode on, Game Bar and Game DVR off, no Game Bar when a controller
echo.   is plugged in, fullscreen exclusive respected.
echo. • Network: Winsock buffers, no Nagle, no network throttling, connectivity test
echo.   through Cloudflare.
echo. • Explorer: opens This PC, shows extensions and hidden files; no recent files,
echo.   Home, Gallery or 3D Objects; dark theme; no widgets, lock screen, autoplay or
echo.   suggestions; taskbar without Task View or Search.
echo. • Context menu: Share, Send to, Previous Versions, Edit, Pin, Rotate... removed;
echo.   New Blank Document, Take Ownership and a firewall menu for .exe files added.
echo. • Privacy: app permissions denied except camera, microphone and screen capture;
echo.   no activity tracking, cloud search, suggested apps or notifications; Edge and
echo.   Chrome don't run in the background.
echo. • System: UAC off, startup programs (Run keys) cleared, no Store or Maps
echo.   auto-update, no Storage Sense, long paths allowed, fewer Event Viewer errors.
echo. • Sound: no system or startup sounds. Accessibility shortcuts and Narrator off.
echo. • Mouse: no pointer acceleration. NVIDIA: no tray icon, old sharpening, no HDCP.
pause
mode con cols=90 lines=35
goto SystemConfig

:: --- [03] Plan d'alimentation ------------------------------------------------
:: Optimisé ou économie (scripts du dépôt), Équilibré seul (copié sous un GUID à part,
:: les autres plans supprimés), ou retour aux plans de Windows.
:PowerPlan
echo. Optimize the power plan?
echo. Optimiser le plan d'alimentation ?
call :AskChoice "['Y'es/'N'o/'E'co/'K'eep Balanced/'R'eset] :" YNEKR

if /i "%RESPONSE%"=="n" goto Main_menu
if /i "%RESPONSE%"=="y" goto PowerPlan_Optimize
if /i "%RESPONSE%"=="e" goto PowerPlan_Eco
if /i "%RESPONSE%"=="k" goto PowerPlan_KeepBalanced
if /i "%RESPONSE%"=="r" goto PowerPlan_Reset

:PowerPlan_Optimize
call :FetchRunDelete "%URL_POWERPLAN%" "PowerPlan.bat"
powercfg /list
pause
goto Main_menu

:PowerPlan_Eco
call :FetchRunDelete "%URL_TWEAKS_BATTERY%" "TweaksBattery.bat"
sc query "%SVC_TIMER_RESOLUTION%" >nul 2>&1 && (
    echo. Timer Resolution now only applies to itself: [07] removes it, or reinstalls it.
    echo. Timer Resolution ne vaut plus que pour lui-même : [07] le retire, ou le réinstalle.
)
powercfg /list
pause
goto Main_menu

:PowerPlan_KeepBalanced
powercfg -restoredefaultschemes >nul 2>&1
powercfg -duplicatescheme %GUID_SCHEME_BALANCED% %GUID_SCHEME_CUSTOM% >nul 2>&1
powercfg -setactive "%GUID_SCHEME_CUSTOM%" >nul 2>&1
for %%g in (
    %GUID_SCHEME_BALANCED%
    %GUID_SCHEME_POWER_SAVER%
    %GUID_SCHEME_HIGH_PERFORMANCE%
    %GUID_SCHEME_ULTIMATE_PERFORMANCE%
) do powercfg -delete %%g >nul 2>&1
powercfg /hibernate on >nul 2>&1
powercfg /list
pause
goto Main_menu

:PowerPlan_Reset
powercfg -restoredefaultschemes >nul 2>&1
powercfg /hibernate on >nul 2>&1
:: Réglages retirés ou remis à leur valeur de Windows.
reg delete "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v "HibernateEnabled" /f >nul 2>&1
reg delete "HKLM\Software\Microsoft\Windows\CurrentVersion\Explorer\FlyoutMenuSettings" /f >nul 2>&1
reg delete "HKLM\SYSTEM\CurrentControlSet\Control\Power\PowerThrottling" /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v "HibernateEnabledDefault" /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power" /v "HiberbootEnabled" /t REG_DWORD /d 1 /f >nul 2>&1
:: Valeurs de Windows pour le parcage des cœurs et les réglages USB (de nouveau masqués).
reg add "HKLM\SYSTEM\ControlSet001\Control\Power\PowerSettings\54533251-82be-4824-96c1-47b60b740d00\0cc5b647-c1df-4637-891a-dec35c318583" /v "ValueMax" /t REG_DWORD /d 100 /f >nul 2>&1
reg add "HKLM\SYSTEM\ControlSet001\Control\Power\PowerSettings\2a737441-1930-4402-8d77-b2bebba308a3\0853a681-27c8-4100-a2fd-82013e970683" /v "Attributes" /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\ControlSet001\Control\Power\PowerSettings\2a737441-1930-4402-8d77-b2bebba308a3\d4e98f31-5ffe-4ce1-be31-1b38b384c009" /v "Attributes" /t REG_DWORD /d 1 /f >nul 2>&1
powercfg /list
pause
goto Main_menu

:: --- [04] Menu services ------------------------------------------------------
:: Désactive les services inutiles (après une copie de leur état sur le bureau), ou les rétablit.
:Services_menu
cls
echo ╔══════════════════════════════════════════════════════════════╗
echo ║                                                              ║
echo ║                      ✦ Services ✦                            ║
echo ║                                                              ║
echo ╚══════════════════════════════════════════════════════════════╝
echo.
echo   [01] ⚡ Disable all but system services / Désactiver tout sauf les services système
echo   [02] ⚡ Restore all / Tout rétablir
echo   [03] ⚡ Open Services, sorted by startup type / Ouvrir Services, trié par démarrage
echo   [04] ⚡ Also disable the event log / Désactiver aussi le journal d'événements
echo   [X]  Back / Retour
echo.
call :ReadMenuChoice

for %%c in (x q quit exit) do if /i "%RESPONSE%"=="%%c" goto Main_menu
if "%RESPONSE%"=="1" goto Services_Disable
if "%RESPONSE%"=="2" goto Services_Restore
if "%RESPONSE%"=="3" goto Services_Open
if "%RESPONSE%"=="4" goto Services_EventLog
call :InvalidChoice
goto Services_menu

:Services_Disable
:: La première fois, le démarrage actuel de chaque service est noté dans un script
:: du bureau, qui les remet tous comme avant.
set "SERVICES_BACKUP=%USERPROFILE%\Desktop\Backup Services.bat"
if not exist "%SERVICES_BACKUP%" (
    echo [ INITIALIZATION ] Please wait... Services saved to the desktop: Backup Services.bat
    echo @echo off>"%SERVICES_BACKUP%"
    call :Ansi
    powershell -NoLogo -NoProfile -Command ^
     "$services = Get-CimInstance Win32_Service | Where-Object { $_.Name -notmatch '_[A-Fa-f0-9]{4,}$' };" ^
     "foreach ($service in $services) {" ^
     "  $mode = switch ($service.StartMode) { 'Auto' {'auto'} 'Manual' {'demand'} 'Disabled' {'disabled'} Default {'demand'} };" ^
     "  Add-Content '%SERVICES_BACKUP%' ('sc config \"' + $service.Name + '\" start= ' + $mode + ' >nul 2>&1')" ^
     "}"
    call :Utf8
)
echo [ INITIALIZATION ] Please wait... The changes take effect after a restart.
call :FetchRunDelete "%URL_DISABLE_SERVICES%" "Disable services.bat"
call :Done
goto Services_menu

:Services_Restore
echo [ INITIALIZATION ] Please wait... The changes take effect after a restart.
call :FetchRunDelete "%URL_RESTORE_SERVICES%" "Restore services.bat"
call :Done
goto Services_menu

:Services_Open
"%SystemRoot%\System32\services.msc"
goto Services_menu

:: À part, car certains anti-triches et installateurs ne démarrent pas sans lui ;
:: [02] le rétablit.
:Services_EventLog
echo. Some anti-cheats and installers need it: if one fails, [02] restores it.
echo. Certains anti-triches et installateurs en ont besoin : si l'un échoue, [02] le rétablit.
call :AskChoice "['Y'es/'N'o] :" YN
if /i "%RESPONSE%"=="n" goto Services_menu
:: Pas d'arrêt immédiat : il entraînerait les services qui dépendent de lui.
sc config EventLog start= disabled >nul 2>&1
echo [ INITIALIZATION ] The change takes effect after a restart.
call :Done
goto Services_menu

:: --- [05] Windows Update -----------------------------------------------------
:: Désactive ses services et renomme leurs DLL en .bak ; "R" les rétablit.
:WindowsUpdate
echo. Disable Windows Update?
echo. Désactiver Windows Update ?
call :AskChoice "['Y'es/'N'o/'R'eset] :" YNR

if /i "%RESPONSE%"=="n" goto Main_menu
if /i "%RESPONSE%"=="y" goto WindowsUpdate_Disable
if /i "%RESPONSE%"=="r" goto WindowsUpdate_Restore

:WindowsUpdate_Disable
call :ServiceDisable "%SVC_WIN_UPDATE_ORCHESTRATOR%"
call :ServiceDisable "%SVC_WIN_UPDATE_AGENT%"
call :ServiceDisable "%SVC_WAAS_MEDIC%"
call :FileDisable "%FILE_WUAUENG%"
call :FileDisable "%FILE_WAASMEDIC%"
call :Done
goto Main_menu

:WindowsUpdate_Restore
call :FileRestore "%FILE_WUAUENG%"
call :FileRestore "%FILE_WAASMEDIC%"
call :ServiceEnable "%SVC_WIN_UPDATE_ORCHESTRATOR%" demand
call :ServiceEnable "%SVC_WIN_UPDATE_AGENT%" demand
call :ServiceEnable "%SVC_WAAS_MEDIC%" demand
:: Time Broker revient à son démarrage par défaut, à la demande.
reg add "HKLM\SYSTEM\CurrentControlSet\Services\TimeBrokerSvc" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
call :Done
goto Main_menu

:: --- [06] Runtimes et frameworks ---------------------------------------------
:: .NET Framework 3.5 et 4.x, Visual C++ 2005 à 2022, Desktop Runtime .NET 7 à 11, DirectX.
:Runtimes
echo [ INITIALIZATION ] Please wait... Keep your hands up
for %%f in (NetFx3 NetFx4-AdvSrvs) do dism /online /Enable-Feature /FeatureName:%%f /All /NoRestart >nul 2>&1
md "%TEMP_DIR%" >nul 2>&1

:: Visual C++ : chaque entrée donne l'URL, le nom local et les arguments silencieux.
for %%p in (
    "https://download.microsoft.com/download/8/B/4/8B42259F-5D70-43F4-AC2E-4B208FD8D66A/vcredist_x86.EXE|vcredist2005_x86.exe|/q"
    "https://download.microsoft.com/download/8/B/4/8B42259F-5D70-43F4-AC2E-4B208FD8D66A/vcredist_x64.EXE|vcredist2005_x64.exe|/q"
    "https://download.microsoft.com/download/5/D/8/5D8C65CB-C849-4025-8E95-C3966CAFD8AE/vcredist_x86.exe|vcredist2008_x86.exe|/quiet /norestart"
    "https://download.microsoft.com/download/5/D/8/5D8C65CB-C849-4025-8E95-C3966CAFD8AE/vcredist_x64.exe|vcredist2008_x64.exe|/quiet /norestart"
    "https://download.microsoft.com/download/1/6/5/165255E7-1014-4D0A-B094-B6A430A6BFFC/vcredist_x86.exe|vcredist2010_x86.exe|/quiet /norestart"
    "https://download.microsoft.com/download/1/6/5/165255E7-1014-4D0A-B094-B6A430A6BFFC/vcredist_x64.exe|vcredist2010_x64.exe|/quiet /norestart"
    "https://download.microsoft.com/download/1/6/B/16B06F60-3B20-4FF2-B699-5E9B7962F9AE/VSU_4/vcredist_x86.exe|vcredist2012_x86.exe|/quiet /norestart"
    "https://download.microsoft.com/download/1/6/B/16B06F60-3B20-4FF2-B699-5E9B7962F9AE/VSU_4/vcredist_x64.exe|vcredist2012_x64.exe|/quiet /norestart"
    "https://download.microsoft.com/download/2/e/6/2e61cfa4-993b-4dd4-91da-3737cd5cd6e3/vcredist_x86.exe|vcredist2013_x86.exe|/quiet /norestart"
    "https://download.microsoft.com/download/2/e/6/2e61cfa4-993b-4dd4-91da-3737cd5cd6e3/vcredist_x64.exe|vcredist2013_x64.exe|/quiet /norestart"
    "https://aka.ms/vs/17/release/vc_redist.x86.exe|vcredist2022_x86.exe|/quiet /norestart"
    "https://aka.ms/vs/17/release/vc_redist.x64.exe|vcredist2022_x64.exe|/quiet /norestart"
) do (
    for /f "tokens=1,2,3 delims=|" %%u in (%%p) do (
        call :FetchOnly "%%u" "%%v" "%TEMP_DIR%"
        if errorlevel 1 goto Main_menu
        start /wait "" "%TEMP_DIR%\%%v" %%w
    )
)

:: Desktop Runtime .NET, dernière mise à jour de chaque version : un jeu demande sa
:: version majeure, qu'une plus récente ne remplace pas. Chacun contient aussi le
:: runtime .NET de base, et son installateur ajoute .NET au PATH : le x64 passe en
:: premier, pour que son dossier précède celui du x86 et que "dotnet" soit le 64 bits.
for %%v in (7.0 8.0 9.0 10.0 11.0) do for %%a in (x64 x86) do (
    call :FetchOnly "https://aka.ms/dotnet/%%v/windowsdesktop-runtime-win-%%a.exe" "windowsdesktop-runtime-%%v-%%a.exe" "%TEMP_DIR%"
    if errorlevel 1 goto Main_menu
    start /wait "" "%TEMP_DIR%\windowsdesktop-runtime-%%v-%%a.exe" /install /quiet /norestart
)

:: DirectX (bibliothèques de juin 2010), en un seul installateur.
call :FetchOnly "https://github.com/stdin82/htfx/releases/download/v0.0.4/DirectX_Redist_Repack_x86_x64_v3.zip" "DirectX_Redist_Repack_x86_x64.zip" "%TEMP_DIR%"
if errorlevel 1 goto Main_menu
tar -xf "%TEMP_DIR%\DirectX_Redist_Repack_x86_x64.zip" -C "%TEMP_DIR%"
if not exist "%TEMP_DIR%\DirectX_Redist_Repack_x86_x64.exe" (
    echo [!] Extraction failed / Échec de l'extraction : DirectX_Redist_Repack_x86_x64.zip
    pause
    goto Main_menu
)
start /wait "" "%TEMP_DIR%\DirectX_Redist_Repack_x86_x64.exe" /y

rd "%TEMP_DIR%" /s /q >nul 2>&1
call :Done
goto Main_menu

:: --- [07] Timer Resolution ---------------------------------------------------
:: Installe le service Timer Resolution (nyaruhodo), ou le retire avec l'ancien STR.
:TimerResolution
echo. On a laptop it shortens battery life: list your games in processes.txt
echo. (next to timer_resolution.exe) so that it only runs while they do.
echo. Sur un portable, il réduit l'autonomie : listez vos jeux dans processes.txt
echo. (à côté de timer_resolution.exe) pour qu'il n'agisse que pendant qu'ils tournent.
echo.
echo. Install the Timer Resolution service?
echo. Installer le service Timer Resolution ?
call :AskChoice "['Y'es/'N'o/'R'emove] :" YNR

if /i "%RESPONSE%"=="n" goto Main_menu
if /i "%RESPONSE%"=="y" goto TimerResolution_Install
if /i "%RESPONSE%"=="r" goto TimerResolution_Remove

:TimerResolution_Install
:: Un service précédent, ou l'ancien STR, est d'abord retiré, puis l'exe est
:: installé dans son propre dossier, où l'utilisateur peut ajouter un processes.txt.
call :RemoveTimerServices
if not exist "%DIR_TIMER_RESOLUTION%" mkdir "%DIR_TIMER_RESOLUTION%"
call :FetchOnly "%URL_TIMER_RESOLUTION%" "timer_resolution.exe" "%DIR_TIMER_RESOLUTION%"
if errorlevel 1 goto Main_menu
sc create "%SVC_TIMER_RESOLUTION%" binPath= "\"%DIR_TIMER_RESOLUTION%\timer_resolution.exe\"" start= auto DisplayName= "Timer Resolution" >nul 2>&1
sc description "%SVC_TIMER_RESOLUTION%" "Raises the Windows timer resolution, always or while the processes listed in processes.txt run." >nul 2>&1
:: Sous Windows 11, sans cette valeur, la demande du service ne vaut que pour
:: lui-même. Elle ne compte qu'après un redémarrage.
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel" /v GlobalTimerResolutionRequests /t REG_DWORD /d 1 /f >nul 2>&1
net start "%SVC_TIMER_RESOLUTION%" >nul 2>&1
sc query "%SVC_TIMER_RESOLUTION%" | findstr STATE
echo. Restart Windows for it to take full effect.
echo. Redémarrez Windows pour qu'il prenne pleinement effet.
pause
goto Main_menu

:TimerResolution_Remove
call :RemoveTimerServices
rd /s /q "%DIR_TIMER_RESOLUTION%" >nul 2>&1
reg delete "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel" /v GlobalTimerResolutionRequests /f >nul 2>&1
sc query "%SVC_TIMER_RESOLUTION%" | findstr STATE
pause
goto Main_menu

:: --- [08] Menu NVIDIA --------------------------------------------------------
:: Pilotes (NVCleanstall), profil 3D, panneau NVIDIA, MSI, Ansel.
:NVIDIA_menu
cls
echo ╔══════════════════════════════════════════════════════════════╗
echo ║                                                              ║
echo ║                     ✦ NVIDIA settings ✦                      ║
echo ║                                                              ║
echo ╚══════════════════════════════════════════════════════════════╝
echo.
echo   [01] ⚡ Install the driver with NVCleanstall / Installer le pilote avec NVCleanstall
echo   [02] ⚡ Apply low-latency 3D settings / Appliquer les réglages 3D basse latence
echo   [03] ⚡ Open the NVIDIA Control Panel / Ouvrir le panneau de configuration NVIDIA
echo   [04] ⚡ Check the GPU's MSI mode / Vérifier le mode MSI du GPU
echo   [05] ⚡ Enable or disable Ansel / Activer ou désactiver Ansel
echo   [X]  Back / Retour
echo.
call :ReadMenuChoice

for %%c in (x q quit exit) do if /i "%RESPONSE%"=="%%c" goto Main_menu
if "%RESPONSE%"=="1" goto NVIDIA_Cleanstall
if "%RESPONSE%"=="2" goto NVIDIA_ProfileInspector
if "%RESPONSE%"=="3" goto NVIDIA_ControlPanel
if "%RESPONSE%"=="4" goto NVIDIA_MsiUtility
if "%RESPONSE%"=="5" goto NVIDIA_Ansel
call :InvalidChoice
goto NVIDIA_menu

:NVIDIA_Cleanstall
:: https://techpowerup.com/download/techpowerup-nvcleanstall/
call :FetchOnly "%URL_NVCLEANSTALL%" "NVCleanstall.exe" "%Temp%"
if errorlevel 1 goto NVIDIA_menu
"%Temp%\NVCleanstall.exe" && del "%Temp%\NVCleanstall.exe"
goto NVIDIA_menu

:NVIDIA_ProfileInspector
:: https://github.com/Orbmu2k/nvidiaProfileInspector
call :FetchOnly "%URL_NVIDIA_PROFILE_INSPECTOR%" "NVIDIA Profile Inspector.exe" "%Temp%"
if errorlevel 1 goto NVIDIA_menu
call :FetchOnly "%URL_NVIDIA_BASE_PROFILE%" "NvidiaBaseProfile.nip" "%Temp%"
if errorlevel 1 goto NVIDIA_menu
"%Temp%\NVIDIA Profile Inspector.exe" "%Temp%\NvidiaBaseProfile.nip"
del "%Temp%\NVIDIA Profile Inspector.exe" "%Temp%\NvidiaBaseProfile.nip"
goto NVIDIA_menu

:NVIDIA_ControlPanel
start "" "shell:appsFolder\NVIDIACorp.NVIDIAControlPanel_56jybvy8sckqj!NVIDIACorp.NVIDIAControlPanel"
echo ══════════════════════════════════════════════════════════════════════════════════════════
echo. In the NVIDIA Control Panel / Dans le panneau de configuration NVIDIA :
echo. • Configure Surround, PhysX: select your main graphics card.
echo. • Change resolution: use NVIDIA color settings.
echo. • Adjust desktop size and position: No scaling, perform scaling on Display.
echo. • System information: check that Resizable BAR is enabled, if the GPU supports it.
pause
goto NVIDIA_menu

:NVIDIA_MsiUtility
:: Les interruptions MSI soulagent le processeur : à activer si le GPU les gère.
:: https://forums.guru3d.com/threads/windows-line-based-vs-message-signaled-based-interrupts-msi-tool.378044/
call :FetchOnly "%URL_MSI_UTIL%" "MSI utility v3.exe" "%Temp%"
if errorlevel 1 goto NVIDIA_menu
"%Temp%\MSI utility v3.exe" && del "%Temp%\MSI utility v3.exe"
goto NVIDIA_menu

:NVIDIA_Ansel
echo. Enable or disable Ansel? / Activer ou désactiver Ansel ?
call :AskChoice "['E'nable/'D'isable/'N'othing] :" EDN
if /i "%RESPONSE%"=="e" call :AnselSet on
if /i "%RESPONSE%"=="d" call :AnselSet off
goto NVIDIA_menu

:: --- [09] Réglages réseau ----------------------------------------------------
:: Network.bat du dépôt optimise la pile réseau et les cartes ; "R" lance
:: NetworkReset.bat, qui remet les réglages de Windows (pare-feu à part).
:Network
echo. Optimize the network settings?
echo. Optimiser les réglages réseau ?
call :AskChoice "['Y'es/'N'o/'R'eset] :" YNR

if /i "%RESPONSE%"=="n" goto Main_menu
if /i "%RESPONSE%"=="y" goto Network_Apply
if /i "%RESPONSE%"=="r" goto Network_Reset

:Network_Apply
echo [ INITIALIZATION ] Please wait... Keep your hands up
call :Ansi
call :FetchRunDelete "%URL_NETWORK%" "Network.bat"
call :Utf8
call :Done
goto Main_menu

:Network_Reset
echo [ INITIALIZATION ] Please wait... The connection drops for a moment. Restart afterwards.
call :Ansi
call :FetchRunDelete "%URL_NETWORK_RESET%" "NetworkReset.bat"
call :Utf8
call :Done
goto Main_menu

:: --- [10] Bluetooth ----------------------------------------------------------
:: Désactive les services et les périphériques Bluetooth ; "R" les réactive.
:Bluetooth
echo. Disable Bluetooth devices and services?
echo. Désactiver les périphériques et services Bluetooth ?
call :AskChoice "['Y'es/'N'o/'R'eset] :" YNR

if /i "%RESPONSE%"=="n" goto Main_menu
if /i "%RESPONSE%"=="y" goto Bluetooth_Disable
if /i "%RESPONSE%"=="r" goto Bluetooth_Restore

:Bluetooth_Disable
call :ServiceDisable "%SVC_BLUETOOTH%"
call :ServiceDisable "%SVC_BLUETOOTH_AUDIO%"
call :Ansi
powershell -Command "Get-PnpDevice -Class Net, Bluetooth | Where-Object FriendlyName -like '*Bluetooth*' | Disable-PnpDevice -Confirm:$false -ErrorAction SilentlyContinue"
call :Utf8
call :Done
goto Main_menu

:Bluetooth_Restore
call :ServiceEnable "%SVC_BLUETOOTH%" demand
call :ServiceEnable "%SVC_BLUETOOTH_AUDIO%" demand
call :Ansi
powershell -Command "Get-PnpDevice -Class Net, Bluetooth | Where-Object FriendlyName -like '*Bluetooth*' | Enable-PnpDevice -Confirm:$false -ErrorAction SilentlyContinue"
call :Utf8
call :Done
goto Main_menu

:: --- [11] Wi-Fi --------------------------------------------------------------
:: Désactive le service et les cartes Wi-Fi ; "R" les réactive.
:Wifi
echo. Disable Wi-Fi adapters and service?
echo. Désactiver les cartes et le service Wi-Fi ?
call :AskChoice "['Y'es/'N'o/'R'eset] :" YNR

if /i "%RESPONSE%"=="n" goto Main_menu
if /i "%RESPONSE%"=="y" goto Wifi_Disable
if /i "%RESPONSE%"=="r" goto Wifi_Restore

:Wifi_Disable
call :ServiceDisable "%SVC_WIFI%"
call :Ansi
powershell -Command "Get-PnpDevice -Class Net | Where-Object { $_.FriendlyName -like '*Wi-Fi*' -or $_.FriendlyName -like '*Wireless*' } | Disable-PnpDevice -Confirm:$false -ErrorAction SilentlyContinue"
call :Utf8
call :Done
goto Main_menu

:Wifi_Restore
call :ServiceEnable "%SVC_WIFI%" auto
call :Ansi
powershell -Command "Get-PnpDevice -Class Net | Where-Object { $_.FriendlyName -like '*Wi-Fi*' -or $_.FriendlyName -like '*Wireless*' } | Enable-PnpDevice -Confirm:$false -ErrorAction SilentlyContinue"
call :Utf8
call :Done
goto Main_menu

:: --- [12] SmartScreen et Edge ------------------------------------------------
:: Renomme smartscreen.exe en .bak et interdit msedge.exe ; "R" rétablit les deux.
:SmartScreen
echo. Disable SmartScreen and block Edge?
echo. Désactiver SmartScreen et bloquer Edge ?
call :AskChoice "['Y'es/'N'o/'R'eset] :" YNR

if /i "%RESPONSE%"=="n" goto Main_menu
if /i "%RESPONSE%"=="y" goto SmartScreen_Disable
if /i "%RESPONSE%"=="r" goto SmartScreen_Restore

:SmartScreen_Disable
taskkill /im smartscreen.exe /f >nul 2>&1
call :FileDisable "%FILE_SMARTSCREEN%"
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "DisallowRun" /t REG_DWORD /d "1" /f >nul 2>&1
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowRun" /v "Edge" /t REG_SZ /d "msedge.exe" /f >nul 2>&1
call :Done
goto Main_menu

:SmartScreen_Restore
call :FileRestore "%FILE_SMARTSCREEN%"
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowRun" /v "Edge" /f >nul 2>&1
call :Done
goto Main_menu

:: --- [13] Blocage du pistage -------------------------------------------------
:: Ajoute les hôtes et règles de pare-feu du dépôt ; "R" les retire ; "C" remet à zéro
:: tout le pare-feu et le fichier hosts.
:SpyBlock
echo. Block tracking IPs (WindowsSpyBlocker list, hosts file and firewall)?
echo. Windows will no longer receive its updates.
echo. Bloquer les IP de pistage (liste WindowsSpyBlocker, fichier hosts et pare-feu) ?
echo. Windows ne recevra plus ses mises à jour.
call :AskChoice "['Y'es/'N'o/'R'eset/'C'lean all] :" YNRC

if /i "%RESPONSE%"=="n" goto Main_menu
if /i "%RESPONSE%"=="y" goto SpyBlock_Apply
if /i "%RESPONSE%"=="r" goto SpyBlock_Restore
if /i "%RESPONSE%"=="c" goto SpyBlock_CleanAll

:SpyBlock_Apply
call :FetchRunDelete "%URL_HOSTS_ADD%" "CustomHostsAdd.bat"
call :FetchRunDelete "%URL_FIREWALL_ADD%" "FirewallRulesAdd.bat"
call :Done
goto Main_menu

:SpyBlock_Restore
call :FetchRunDelete "%URL_HOSTS_REMOVE%" "CustomHostsRemove.bat"
call :FetchRunDelete "%URL_FIREWALL_REMOVE%" "FirewallRulesRemove.bat"
call :Done
goto Main_menu

:SpyBlock_CleanAll
:: Pare-feu remis à zéro, et fichier hosts réécrit tel que Windows le livre.
netsh advfirewall reset
(
    echo # localhost name resolution is handled within DNS itself.
    echo # 127.0.0.1       localhost
    echo # ::1             localhost
) > "%SystemRoot%\System32\drivers\etc\hosts"
call :Done
goto Main_menu

:: --- [14] Menu divers --------------------------------------------------------
:: Retraits (sons, IA, Edge, applications), raccourcis, réparation, outils et codecs
:: de Microsoft, nettoyage, corbeilles, site.
:Misc_menu
cls
echo ╔══════════════════════════════════════════════════════════════╗
echo ║                                                              ║
echo ║                      ✦ Miscellaneous ✦                       ║
echo ║                                                              ║
echo ╚══════════════════════════════════════════════════════════════╝
echo.
echo   [01] ⚡ Remove Windows sounds / Supprimer les sons de Windows
echo   [02] ⚡ Classic context menu / Menu contextuel classique
echo   [03] ⚡ Remove Windows AI features / Retirer les fonctions d'IA de Windows
echo   [04] ⚡ Remove Microsoft Edge / Supprimer Microsoft Edge
echo   [05] ⚡ Uninstall preinstalled apps / Désinstaller les applications préinstallées
echo   [06] ⚡ Steam shortcut without the browser / Raccourci Steam sans navigateur
echo   [07] 🐺 LibreWolf
echo   [08] ⚡ Make Valorant work / Faire fonctionner Valorant
echo   [09] ⚡ Repair Windows (DISM + SFC) / Réparer Windows (DISM + SFC)
echo   [10] ⚡ Get or update Microsoft tools / Obtenir ou mettre à jour les outils Microsoft
echo   [11] ⚡ Get or update VP9 and AV1 video codecs / Obtenir ou mettre à jour les codecs vidéo VP9 et AV1
echo   [12] ⚡ Full Disk Cleanup on every drive / Nettoyage de disque complet partout
echo   [13] ⚡ Reset recycle bins / Réinitialiser les corbeilles
echo   [14] ⚡ ASCII art
echo   [15] 🌐 Website / Site web
echo   [X]  Back / Retour
echo.
call :ReadMenuChoice

for %%c in (x q quit exit) do if /i "%RESPONSE%"=="%%c" goto Main_menu
if "%RESPONSE%"=="1"  goto Misc_RemoveSounds
if "%RESPONSE%"=="2"  goto Misc_ClassicContextMenu
if "%RESPONSE%"=="3"  goto Misc_RemoveAI
if "%RESPONSE%"=="4"  goto Misc_RemoveEdge
if "%RESPONSE%"=="5"  goto Misc_RemovePreinstalled
if "%RESPONSE%"=="6"  goto Misc_SteamShortcut
if "%RESPONSE%"=="7"  goto Misc_LibreWolf
if "%RESPONSE%"=="8"  goto Misc_Valorant
if "%RESPONSE%"=="9"  goto Misc_RepairSystem
if "%RESPONSE%"=="10" goto Misc_MicrosoftTools
if "%RESPONSE%"=="11" goto Misc_VideoCodecs
if "%RESPONSE%"=="12" goto Misc_DiskCleanup
if "%RESPONSE%"=="13" goto Misc_RecycleBins
if "%RESPONSE%"=="14" goto Misc_AsciiArt
if "%RESPONSE%"=="15" goto Misc_Website
call :InvalidChoice
goto Misc_menu

:Misc_RemoveSounds
reg delete "HKCU\AppEvents\Schemes\Apps" /f >nul 2>&1
call :Done
goto Misc_menu

:Misc_ClassicContextMenu
echo. Restore the classic Windows 10 context menu?
echo. Rétablir le menu contextuel classique de Windows 10 ?
call :AskChoice "['Y'es/'N'o/'R'eset] :" YNR
if /i "%RESPONSE%"=="y" reg add "HKCU\Software\Classes\CLSID\%CLSID_CLASSIC_CONTEXT_MENU%\InprocServer32" /ve /t REG_SZ /d "" /f >nul 2>&1
if /i "%RESPONSE%"=="r" reg delete "HKCU\Software\Classes\CLSID\%CLSID_CLASSIC_CONTEXT_MENU%" /f >nul 2>&1
goto Misc_menu

:Misc_RemoveAI
:: https://github.com/zoicware/RemoveWindowsAI
call :Ansi
powershell -Command "& ([scriptblock]::Create((irm 'https://kutt.it/RWAI')))"
call :Utf8
call :Done
goto Misc_menu

:Misc_RemoveEdge
:: https://github.com/he3als/EdgeRemover
call :Ansi
powershell -Command "iex(irm https://cdn.jsdelivr.net/gh/he3als/EdgeRemover@main/get.ps1)"
call :Utf8
call :Done
goto Misc_menu

:Misc_RemovePreinstalled
"%SystemRoot%\System32\OneDriveSetup.exe" /uninstall >nul 2>&1
for %%c in (
    Microsoft.Windows.MSPaint~~~~0.0.1.0
    Microsoft.Windows.SnippingTool~~~~0.0.1.0
    Media.WindowsMediaPlayer~~~~0.0.12.0
) do dism /online /Remove-Capability /CapabilityName:%%c /Quiet /NoRestart >nul 2>&1
call :Ansi
powershell -Command "Get-AppxPackage -AllUsers '*OutlookForWindows*' | Remove-AppxPackage -AllUsers -ErrorAction Continue"
call :Utf8
call :Done
goto Misc_menu

:Misc_SteamShortcut
:: Steam ouvert sur la liste des jeux, sans son navigateur intégré.
call :Ansi
powershell -Command ^
 "$shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut('%USERPROFILE%\Desktop\Steam - No browser.lnk');" ^
 "$shortcut.TargetPath = '%ProgramFiles(x86)%\Steam\Steam.exe';" ^
 "$shortcut.Arguments = 'silent -noverifyfiles -no-browser +open steam://open/minigameslist';" ^
 "$shortcut.Save()"
call :Utf8
call :Done
goto Misc_menu

:Misc_LibreWolf
start "" "https://librewolf.net/installation/windows/"
call :FetchOnly "%URL_LIBREWOLF_REGISTER%" "LibreWolf Register.bat" "%USERPROFILE%\Desktop"
echo. Recommended LibreWolf settings / Réglages LibreWolf conseillés :
echo. • Uncheck:
echo.    Delete cookies and site data when LibreWolf is closed
echo.    Enable ResistFingerprinting
echo.    Support LibreWolf
echo.    Enforce OCSP hard-fail (optional)
echo. • Check:
echo.    Fix major site issues (recommended)
echo.    Fix minor site issues
echo.    Open previous windows and tabs (optional)
echo.    Enable WebGL
echo.
echo. LibreWolf Portable: move "LibreWolf Register.bat" from the desktop to the folder
echo. of LibreWolf-Portable.exe, then run it to register LibreWolf as a browser.
pause
goto Misc_menu

:Misc_Valorant
:: Vanguard exige la planification GPU matérielle et l'intégrité de la mémoire (HVCI).
reg add "HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers" /v HwSchMode /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" /v Enabled /t REG_DWORD /d 1 /f >nul 2>&1
call :Done
goto Misc_menu

:Misc_RepairSystem
dism /Online /Cleanup-Image /RestoreHealth && sfc /scannow
pause
goto Misc_menu

:Misc_MicrosoftTools
:: Outils Sysinternals de Microsoft, en dernière version depuis live.sysinternals.com,
:: dans un dossier du bureau : relancer l'option les met à jour.
:: Autoruns : programmes lancés au démarrage ; Process Explorer : processus ;
:: Process Monitor : fichiers, registre et réseau d'un processus ; TCPView :
:: connexions ; Sysmon : journal permanent des processus et connexions (à installer
:: avec une configuration) ; Sigcheck : signatures et VirusTotal ; Strings : texte
:: contenu dans un exe ; ZoomIt : zoom et annotations à l'écran ; RAMMap : mémoire,
:: et vidage de la liste Standby ; ListDLLs : DLL chargées par un processus ;
:: Coreinfo : fonctions et topologie du processeur ; Handle : processus qui garde
:: un fichier ouvert. PsExec n'y est pas : les antivirus le signalent souvent.
set "DIR_MICROSOFT_TOOLS=%USERPROFILE%\Desktop\Microsoft Tools"
if not exist "%DIR_MICROSOFT_TOOLS%" mkdir "%DIR_MICROSOFT_TOOLS%"
for %%t in (
    Autoruns64 procexp64 Procmon64 tcpview64 Sysmon64 sigcheck64 strings64 ZoomIt64
    RAMMap64 Listdlls64 Coreinfo64 handle64
) do call :FetchReplace "https://live.sysinternals.com/%%t.exe" "%%t.exe" "%DIR_MICROSOFT_TOOLS%"
start "" "%DIR_MICROSOFT_TOOLS%"
call :Done
goto Misc_menu

:Misc_VideoCodecs
:: Extensions vidéo VP9 et AV1 du Microsoft Store, installées ou mises à jour sans le
:: Store ni winget par call/StoreInstall.ps1. Elles ajoutent ces formats à Media
:: Foundation, le décodage vidéo de Windows utilisé par les jeux et les applications ;
:: les packs comme K-Lite ne visent que DirectShow et ne les remplacent pas.
:: L'installation passe par ClipSVC (licences du Store). Désactivé par [04] via le
:: registre, il ne redevient démarrable qu'après un redémarrage, et sc config ne peut
:: pas le modifier (service protégé) : on le remet en manuel et on demande de
:: redémarrer puis de relancer l'option. Un repère dans %DIR_STATE% retient qu'il faut
:: le désactiver de nouveau après l'installation ; sinon on n'y touche pas.
reg query "HKLM\SYSTEM\CurrentControlSet\Services\%SVC_CLIENT_LICENSE%" /v Start 2>nul | find "0x4" >nul
if not errorlevel 1 (
    if not exist "%DIR_STATE%" mkdir "%DIR_STATE%"
    type nul > "%FILE_CLIPSVC_REENABLED%"
    reg add "HKLM\SYSTEM\CurrentControlSet\Services\%SVC_CLIENT_LICENSE%" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
)
:: sc renvoie le code d'erreur Windows : 1058, service encore désactivé jusqu'au redémarrage.
if exist "%FILE_CLIPSVC_REENABLED%" (
    sc start "%SVC_CLIENT_LICENSE%" >nul 2>&1
    if errorlevel 1058 if not errorlevel 1059 (
        echo. ClipSVC ^(Store licenses^) was disabled: restart Windows, then run this option again.
        echo. ClipSVC ^(licences du Store^) était désactivé : redémarrez Windows, puis relancez cette option.
        pause
        goto Misc_menu
    )
)
call :FetchOnly "%URL_STORE_INSTALL%" "StoreInstall.ps1" "%Temp%"
if not errorlevel 1 (
    call :Ansi
    powershell -NoProfile -ExecutionPolicy Bypass -File "%Temp%\StoreInstall.ps1" %STORE_ID_VP9% %STORE_ID_AV1%
    call :Utf8
    del "%Temp%\StoreInstall.ps1" >nul 2>&1
)
if exist "%FILE_CLIPSVC_REENABLED%" (
    sc stop "%SVC_CLIENT_LICENSE%" >nul 2>&1
    reg add "HKLM\SYSTEM\CurrentControlSet\Services\%SVC_CLIENT_LICENSE%" /v Start /t REG_DWORD /d 4 /f >nul 2>&1
    del "%FILE_CLIPSVC_REENABLED%" >nul 2>&1
)
pause
goto Misc_menu

:Misc_DiskCleanup
:: sageset.reg coche toutes les catégories du profil 1 du Nettoyage de disque.
call :FetchOnly "%URL_SAGESET_REG%" "sageset.reg" "%Temp%"
if errorlevel 1 goto Misc_menu
reg import "%Temp%\sageset.reg" >nul 2>&1
del "%Temp%\sageset.reg" >nul 2>&1
cleanmgr.exe /dc /sagerun:1
goto Misc_menu

:Misc_RecycleBins
:: Corbeilles des disques internes laissées par d'anciennes installations de Windows, ou
:: corrompues : supprimées, sauf celles des comptes qui ont encore un profil (système
:: compris ; rien n'est fait si la liste des profils est illisible). La corbeille de
:: l'utilisateur est vidée. Seuls les dossiers nommés d'après un SID sont traités : leur
:: nom passe tel quel à cmd. rd /s supprime les jonctions sans suivre leur cible,
:: contrairement à Remove-Item sous PowerShell 5.1. Un dossier qui résiste est repris
:: par icacls, sur les liens eux-mêmes (/l) et sans dépendre de la langue de Windows,
:: contrairement à takeown /d.
echo. Empty your recycle bin and delete those left by previous Windows installs?
echo. Vider la corbeille et supprimer celles laissées par les anciennes installations de Windows ?
call :AskChoice "['Y'es/'N'o] :" YN
if /i not "%RESPONSE%"=="y" goto Misc_menu
call :Ansi
powershell -NoProfile -Command ^
 "$profiles = (Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList').PSChildName;" ^
 "if (-not $profiles) { exit 1 };" ^
 "foreach ($drive in Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3') {" ^
 "  $bin = $drive.DeviceID + '\$Recycle.Bin';" ^
 "  if (-not (Test-Path -LiteralPath $bin)) { continue };" ^
 "  Remove-Item -LiteralPath ($bin + '\desktop.ini') -Force -ErrorAction SilentlyContinue;" ^
 "  foreach ($folder in Get-ChildItem -LiteralPath $bin -Directory -Force | Where-Object { $_.Name -match '^S-1-[0-9-]+$' -and $_.Name -notin $profiles }) {" ^
 "    cmd /c rd /s /q $folder.FullName 2>$null;" ^
 "    if (Test-Path -LiteralPath $folder.FullName) {" ^
 "      icacls $folder.FullName /setowner *S-1-5-32-544 /t /c /q /l | Out-Null;" ^
 "      icacls $folder.FullName /grant *S-1-5-32-544:F /t /c /q /l | Out-Null;" ^
 "      cmd /c rd /s /q $folder.FullName 2>$null" ^
 "    };" ^
 "    if (Test-Path -LiteralPath $folder.FullName) { Write-Host ('  [locked] ' + $folder.FullName) } else { Write-Host ('  ' + $folder.FullName) }" ^
 "  }" ^
 "};" ^
 "Clear-RecycleBin -Force -ErrorAction SilentlyContinue"
call :Utf8
call :Done
goto Misc_menu

:Misc_Website
start "" "%URL_WEBSITE%"
goto Misc_menu

:Misc_AsciiArt
cls
echo. ⠀⠀⠀⠀⠀⠀⠀⠄⣀⠢⢀⣤⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⣄⠀⡔⢀⠂⡜⢭⢻⣍⢯⡻⣝⣿⣿⡿⣟⠂
echo. ⠀⠀⠀⠀⠀⠀⠀⠄⠀⣦⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⡔⡀⢂⠜⣪⢗⡾⣶⡽⣾⣟⣯⠛⠀⠀
echo. ⠀⠀⠀⠀⠀⠄⠀⠠⣶⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣔⠨⡸⡝⣯⣳⢏⣿⠳⠉⠀⢠⣬⡶
echo. ⠠⣓⢤⣂⣄⣀⢀⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡆⠁⣞⡱⣝⠎⠀⢀⠠⣥⠳⡞⡹
echo. ⠀⡄⢉⠲⢿⣼⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡔⣧⡽⠋⠀⣰⣶⣻⣶⣿⢾⣷
echo. ⢤⡈⠉⠲⢤⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠁⢀⡴⢏⡳⢮⡿⣽⣞⠻⡜
echo. ⠒⣭⠳⢶⣼⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⢿⡙⠮⣜⣯⡽⣳⢌⡓⠈
echo. ⡸⣰⢋⣷⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⣻⢿⣻⣿⡽⣗⠋⠄⠀
echo. ⠣⢇⢟⣸⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣧⢟⡿⢣⣟⡻⠘⠀⠀⠀
echo. ⠱⡊⠤⣸⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠨⠗⠋⣁⣤⠖⠊⢁⣀
echo. ⠀⠁⠂⢹⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡏⠀⠀⠀⠀⣿⡂⠹⣿⣿⣿⣿⣿⠙⣿⣿⣿⣿⣿⣿⣿⣿⡿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠄⠒⢋⣉⡤⣔⣮⣽⣾
echo. ⢢⠣⣌⢼⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠀⠀⠀⠀⢰⣿⡅⠀⣿⣿⣿⣿⣿⠀⠸⢿⣹⣿⣿⣿⣿⣿⡇⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣶⣻⣿⣿⣿⣿⣿⣿⣿
echo. ⢃⡉⠠⢸⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡟⣼⢹⠀⠀⠀⠀⣾⠿⡇⠀⣿⣿⣿⣿⡏⠀⠀⣞⣧⣻⠟⢿⣿⣿⢠⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⣧⠱⣌⣳⣽⣻⣿⣿⣻
echo. ⠀⢒⡕⣺⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠁⡇⠈⣇⠀⠀⠀⠈⡆⢳⠀⠇⡟⠋⠉⠀⠀⠀⠃⢙⣠⣤⣤⣼⣯⣚⣟⢸⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠀⠌⠑⠌⢳⠛⡛⠏⠛⠉
echo. ⡘⢷⣌⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡟⠉⢻⣀⣧⣤⣽⣦⣤⣄⠀⠰⡀⠃⠀⠀⠀⠀⠀⠀⡴⠟⠛⣉⣉⡉⠉⠈⠉⠉⠉⠋⢻⣿⣿⣿⣿⣿⣿⣿⣿⣿⠀⢈⠈⠈⠁⠛⠀⠀⠀⣒
echo. ⠉⢣⡛⣿⣿⣿⣿⣿⣿⣿⣿⣿⡧⠖⠛⠉⠉⠉⠀⠀⠐⠒⢢⡄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡾⣠⣲⣾⣿⢿⣷⢶⡄⠀⠀⣽⣿⣿⣿⣿⡿⠟⣿⣿⣿⣿⣿⠛⢁⣤⡶⠿⠛⠋
echo. ⠀⠀⠌⢽⣿⣿⣿⣿⣿⣿⣿⣿⡷⠀⠀⠀⣠⣶⣶⣿⣟⣿⣶⡅⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠃⢿⣿⣿⣿⣿⠀⣿⡀⠀⢻⣬⣙⡻⡿⣡⣾⣿⣿⡍⠈⣀⣤⣬⣤⣶⣲⣶⣿
echo. ⠀⢈⠐⡀⢻⣫⢿⣿⣿⣿⣿⠘⢧⠁⠀⣻⡏⠸⣿⣿⣿⣿⠏⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠑⢄⣉⣛⣋⣡⡴⠃⠀⠀⣿⣿⣿⠟⣠⡛⢿⣿⣿⣷⣲⣽⣿⣿⣷⣾⣷⣿⣿
echo. ⠀⠀⢀⠐⡀⢃⡈⣿⢿⣿⣿⣟⡆⠀⠀⠉⠿⣦⣈⣉⣉⠤⠚⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣿⡟⣡⣶⣿⣿⣾⣿⣿⣿⢿⡿⣿⣿⡿⠿⠛⣋⣡
echo. ⠠⠐⡀⢢⣶⣿⢧⠻⣯⣿⣯⡛⢿⡄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣿⣿⣿⣿⣿⣿⣿⣿⣿⠘⠐⠂⡁⠤⠔⢂⣉⣤⡴
echo. ⣀⠥⠌⣳⢯⣟⣮⣗⣾⣟⣿⣿⣦⣭⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣿⣿⣿⣿⣿⣿⣿⣿⣿⠂⣈⠥⡔⡤⣍⠣⣝⢾⡹
echo. ⠀⠀⠀⠠⠈⠉⠈⠉⠉⠉⣨⣿⣿⣿⣯⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣿⣿⣿⣿⣿⣿⣿⣿⡟⠻⢞⣿⣝⣳⢎⢳⢻⡮⣕
echo. ⠀⠀⢀⠀⡀⠀⠀⣀⣴⣾⣿⣿⣿⣿⣿⣧⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣰⣿⣿⣿⣿⣿⣿⣿⣿⣿⡗⢠⠘⡼⣽⣛⡞⠦⣧⢻⣽
echo. ⠀⢈⠀⡀⡀⢤⠞⡉⢭⣹⣿⣿⣿⣿⣿⣿⣿⣄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠈⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣴⣿⣿⣿⣿⣿⣿⣿⣿⣟⣿⣍⣣⢾⣵⣯⣷⣽⣦⣑⣯⢿
echo. ⠀⠂⣴⣾⡟⣧⠊⡔⢢⠛⣿⣿⣿⣿⣿⣿⣿⣿⣷⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠐⠒⠂⠀⠀⠀⠀⠀⠀⠀⠀⠀⢠⣾⣿⣿⣿⣿⣿⣿⣿⣿⡟⠉⣯⢹⣽⢻⣿⣿⣿⣿⣿⣿⣿⣿
echo. ⣶⣟⠳⣏⡿⣎⠳⣈⡜⣺⣿⠿⢿⣝⡿⣫⢟⣽⣿⣿⠻⣦⣄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⠔⠛⣿⠿⣟⢩⢾⣿⣿⣿⣿⣇⠾⣜⡧⣯⣟⣿⣿⣿⣿⣿⣿⣿⣿
echo. ⠋⢀⢱⣫⣟⢾⡹⢴⡸⣵⡏⣂⢾⡿⣽⣹⣟⣾⣿⡟⢠⡇⠀⣹⠂⠄⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣷⣣⢟⡿⣾⣿⣿⣿⣿⢌⠫⢝⡻⣵⢻⡟⣿⢿⣿⢿⡿⣿⠿
echo. ⠀⢢⠞⣴⢯⢯⣝⣦⢳⡝⡶⣭⣿⣽⣳⣟⡾⣽⡟⢀⡟⠀⢀⡿⠀⠀⠀⠁⠠⠤⠀⠀⠀⠤⠐⠀⠀⠀⠀⠀⠀⠀⢸⡗⠈⠭⣿⣿⣿⣿⡿⢌⠣⡀⡐⢈⠃⠚⠦⣉⠂⠣⠜⡄⢋
echo. ⣜⣷⢻⡜⣯⣾⡞⣥⣓⢾⡽⢎⡷⢯⡷⣯⢟⣽⠃⣸⠁⠀⡼⠃⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢻⡄⢹⣿⣿⣿⣿⢃⡮⡑⢰⢠⣂⡜⣦⡴⣱⣎⣴⣩⡜⣦
echo. ⣿⣯⢷⡻⣏⣷⣟⠶⣙⠮⡙⢪⠜⣯⢽⣯⣿⠃⠄⢃⣠⠞⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠹⣾⣿⣿⣿⡇⠢⢡⡙⢦⡓⡼⣽⣾⣿⣿⣿⣿⣷⣿⣿
echo. ⣿⡹⢇⡳⡹⣞⠘⡈⢅⠢⢁⠂⡘⠤⣋⣶⣡⠴⠚⠉⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣿⣿⣿⣿⠰⡁⢆⠘⣡⠻⣽⣳⣿⣿⣿⣿⢿⣿⣿⣿
echo. ⢣⠝⡢⢍⠱⢈⣂⣌⡤⠦⠶⠶⠞⠛⠋⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢰⣿⣿⣿⠛⠷⣭⣂⠌⢠⠓⡴⣻⣿⣿⣿⣿⣿⣿⣯⣿
echo. ⣇⢾⡱⠞⠈⠉⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣸⣿⣿⡇⠀⠀⠀⠉⠛⠳⠿⣶⣽⣿⣿⣿⣿⣿⣿⣿⣿
pause
goto Misc_menu

:: --- [15] Menu de vérification -----------------------------------------------
:: Raccourcis vers les réglages de Windows à vérifier à la main.
:Check_menu
cls
echo ╔══════════════════════════════════════════════════════════════╗
echo ║                                                              ║
echo ║                 ✦ Check Windows settings ✦                   ║
echo ║                                                              ║
echo ╚══════════════════════════════════════════════════════════════╝
echo.
echo   [01] ⚡ Display scale
echo   [02] ⚡ Startup apps: disable the unwanted ones
echo   [03] ⚡ Windows Update
echo   [04] ⚡ Sound
echo   [05] ⚡ Windows activation
echo   [06] ⚡ Language and region
echo   [07] ⚡ Rename this PC
echo   [08] ⚡ Mouse pointer
echo   [09] ⚡ Device Manager
echo   [10] ⚡ Network Connections
echo   [11] ⚡ Power Options
echo   [12] ⚡ Disk Management
echo   [13] ⚡ Environment Variables
echo   [14] ⚡ Services
echo   [15] ⚡ Windows features
echo   [16] ⚡ Event Viewer
echo   [17] ⚡ IP address and DNS
echo   [18] ⚡ System Information
echo   [19] ⚡ Optimize Drives
echo   [X]  Back / Retour
echo.
call :ReadMenuChoice

for %%c in (x q quit exit) do if /i "%RESPONSE%"=="%%c" goto Main_menu
if "%RESPONSE%"=="1"  start ms-settings:display & goto Check_menu
if "%RESPONSE%"=="2"  start ms-settings:startupapps & goto Check_menu
if "%RESPONSE%"=="3"  start ms-settings:windowsupdate & goto Check_menu
if "%RESPONSE%"=="4"  goto Check_Sound
if "%RESPONSE%"=="5"  start ms-settings:activation & goto Check_menu
if "%RESPONSE%"=="6"  start ms-settings:regionlanguage & goto Check_menu
if "%RESPONSE%"=="7"  start ms-settings:about & goto Check_menu
if "%RESPONSE%"=="8"  start ms-settings:mousetouchpad & goto Check_menu
if "%RESPONSE%"=="9"  start control hdwwiz.cpl & goto Check_menu
if "%RESPONSE%"=="10" "%SystemRoot%\System32\ncpa.cpl" & goto Check_menu
if "%RESPONSE%"=="11" "%SystemRoot%\System32\powercfg.cpl" & goto Check_menu
if "%RESPONSE%"=="12" "%SystemRoot%\System32\diskmgmt.msc" & goto Check_menu
if "%RESPONSE%"=="13" "%SystemRoot%\System32\rundll32.exe" sysdm.cpl,EditEnvironmentVariables & goto Check_menu
if "%RESPONSE%"=="14" "%SystemRoot%\System32\services.msc" & goto Check_menu
if "%RESPONSE%"=="15" optionalfeatures & goto Check_menu
if "%RESPONSE%"=="16" "%SystemRoot%\System32\eventvwr.msc" /s & goto Check_menu
if "%RESPONSE%"=="17" goto Check_IpDns
if "%RESPONSE%"=="18" "%SystemRoot%\System32\msinfo32.exe" & goto Check_menu
if "%RESPONSE%"=="19" "%SystemRoot%\System32\dfrgui.exe" & goto Check_menu
call :InvalidChoice
goto Check_menu

:Check_Sound
start control mmsys.cpl
echo. • Disable the devices you don't use.
echo. • For each device, open Properties:
echo.    Levels: set the volume to 100.
echo.    Enhancements: check Disable all enhancements.
echo.    Advanced: uncheck Allow applications to take exclusive control of this device.
pause
goto Check_menu

:Check_IpDns
set "ip="
set "dns="
for /f "tokens=2 delims=:" %%i in ('ipconfig ^| findstr /i "IPv4"') do if not defined ip set "ip=%%i"
for /f "tokens=2 delims=:" %%i in ('nslookup 127.0.0.1 ^| findstr /i "Address"') do if not defined dns set "dns=%%i"
echo IPv4: %ip: =%
echo DNS : %dns: =%
pause
goto Check_menu

:: --- [16] Outils de développement --------------------------------------------
:: Installe les outils de développement ou ouvre leur page, avec leur état (présent
:: ou non) ; WSL et Ubuntu vont dans le dossier choisi.
:Dev_menu
cls
echo ╔══════════════════════════════════════════════════════════════╗
echo ║                                                              ║
echo ║                    ✦ Developer tools ✦                       ║
echo ║                                                              ║
echo ╚══════════════════════════════════════════════════════════════╝
echo.
call :DevCheck rustc --version
call :DevLine "[01] ⚡ Rust"
call :DevCheckFile "%ProgramFiles%\Oracle\VirtualBox\VBoxManage.exe"
call :DevLine "[02] ⚡ VirtualBox"
call :DevCheck wsl --status
call :DevLine "[03] ⚡ WSL + Ubuntu"
echo   [04] ⚡ Linux build environment (WSL) / Environnement de build Linux (WSL)
call :DevCheckFile "%ProgramFiles%\Android\Android Studio\bin\studio64.exe"
call :DevLine "[05] ⚡ Android Studio"
call :DevCheck node --version
call :DevLine "[06] ⚡ Node.js"
call :DevCheck python --version
call :DevLine "[07] ⚡ Python (WinPython)"
call :DevCheck ffmpeg -version
call :DevLine "[08] ⚡ FFmpeg"
call :DevCheck java -version
call :DevLine "[09] ⚡ Java (portable)"
:: MSYS2 : dans son dossier par défaut, ou gcc déjà dans le PATH.
call :DevCheckFile "%SystemDrive%\msys64\usr\bin\bash.exe"
if not defined DEV_OK call :DevCheck gcc --version
call :DevLine "[10] ⚡ MSYS2 (MinGW-w64)"
call :DevCheckFile "%SystemRoot%\System32\OpenSSH\sshd.exe"
call :DevLine "[11] ⚡ SSH server / Serveur SSH"
echo   [12] ⚡ Environment variables / Variables d'environnement
echo   [13] ⚡ GitHub repository size / Taille d'un dépôt GitHub
echo   [X]  Back / Retour
echo.
call :ReadMenuChoice

for %%c in (x q quit exit) do if /i "%RESPONSE%"=="%%c" goto Main_menu
if "%RESPONSE%"=="1"  set "DEV_URL=https://rust-lang.org/tools/install/" & goto Dev_Installer
if "%RESPONSE%"=="2"  start "" "https://www.virtualbox.org/wiki/Downloads" & goto Dev_menu
if "%RESPONSE%"=="3"  goto Dev_WSL
if "%RESPONSE%"=="4"  goto Dev_LinuxBuild
if "%RESPONSE%"=="5"  start "" "https://developer.android.com/studio" & goto Dev_menu
if "%RESPONSE%"=="6"  set "DEV_URL=https://nodejs.org/en/download" & goto Dev_Installer
if "%RESPONSE%"=="7"  set "DEV_URL=https://winpython.github.io/" & goto Dev_Portable
if "%RESPONSE%"=="8"  set "DEV_URL=https://www.gyan.dev/ffmpeg/builds/" & goto Dev_Portable
if "%RESPONSE%"=="9"  set "DEV_URL=https://portableapps.com/apps/utilities/java_portable" & goto Dev_Portable
if "%RESPONSE%"=="10" goto Dev_MSYS2
if "%RESPONSE%"=="11" goto Dev_SSH
if "%RESPONSE%"=="12" "%SystemRoot%\System32\rundll32.exe" sysdm.cpl,EditEnvironmentVariables & goto Dev_menu
if "%RESPONSE%"=="13" goto Dev_RepoSize
call :InvalidChoice
goto Dev_menu

:: Outil dont l'installateur l'ajoute au PATH : seul un nouveau terminal le voit.
:Dev_Installer
start "" "%DEV_URL%"
echo. Once installed, open a new terminal so that it is found on the PATH.
echo. Une fois installé, ouvrez un nouveau terminal pour qu'il soit trouvé dans le PATH.
pause
goto Dev_menu

:: Outil portable, sans installateur : son dossier s'ajoute au PATH à la main.
:Dev_Portable
start "" "%DEV_URL%"
echo. Portable: add the folder that contains its .exe to the PATH with [12].
echo. Portable : ajoutez le dossier qui contient son .exe au PATH avec [12].
pause
goto Dev_menu

:Dev_WSL
:: Fonctionnalités et périphériques de virtualisation réactivés : [02] les retire.
for %%f in (VirtualMachinePlatform Microsoft-Windows-Subsystem-Linux HypervisorPlatform) do (
    dism /online /Enable-Feature /FeatureName:%%f /All /NoRestart >nul 2>&1
)
call :Ansi
powershell -Command "Get-PnpDevice | Where-Object { $_.FriendlyName -like '*Hyper-V Virtualization Infrastructure*' -or $_.FriendlyName -like '*Virtual Drive Enumerator*' } | Enable-PnpDevice -Confirm:$false"
call :Utf8
:Dev_WSL_Location
echo. Folder for Ubuntu (empty: %SystemDrive%\WSL\Ubuntu).
echo. Dossier d'Ubuntu (vide : %SystemDrive%\WSL\Ubuntu).
set "WSL_LOCATION="
set /p "WSL_LOCATION=Path / Chemin : "
if not defined WSL_LOCATION set "WSL_LOCATION=%SystemDrive%\WSL\Ubuntu"
:: Sans les guillemets, si le chemin a été collé avec.
set "WSL_LOCATION=%WSL_LOCATION:"=%"
if not exist "%WSL_LOCATION:~0,3%" (
    echo [!] Drive not found / Lecteur introuvable : %WSL_LOCATION:~0,3%
    goto Dev_WSL_Location
)
wsl --install Ubuntu --location "%WSL_LOCATION%"
echo. Restart Windows to finish / Redémarrez Windows pour terminer.
pause
goto Dev_menu

:Dev_LinuxBuild
:: Pour compiler des applications graphiques Rust sous Linux : paquets système (X11,
:: clavier, OpenGL, polices, manettes), Rust, puis Zig et cargo-zigbuild pour viser
:: une glibc plus ancienne que celle d'Ubuntu (SteamOS, distributions moins récentes).
wsl -d Ubuntu -- true >nul 2>&1
if errorlevel 1 (
    echo [!] Ubuntu not found: install it with [03].
    echo [!] Ubuntu introuvable : installez-le avec [03].
    pause
    goto Dev_menu
)
set "PKGS=build-essential pkg-config curl git libx11-dev libxkbcommon-dev libxkbcommon-x11-dev libxcb1-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libgl1-mesa-dev libegl1-mesa-dev libfontconfig1-dev libudev-dev"
echo [ INITIALIZATION ] Installing system packages in Ubuntu...
wsl -d Ubuntu -u root -- bash -c "apt-get update -qq && apt-get install -y -qq %PKGS%"
:: udev et systemd échouent parfois à se configurer, en tentant de démarrer de vrais
:: services : policy-rc.d bloque ces démarrages, puis l'installation est retentée.
if errorlevel 1 (
    wsl -d Ubuntu -u root -- bash -c "printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d && dpkg --configure -a"
    wsl -d Ubuntu -u root -- bash -c "apt-get install -y -qq %PKGS%"
)
:: Rust pour l'utilisateur par défaut (~/.cargo), pas pour root : sinon un « wsl »
:: normal ne trouve pas cargo.
echo [ INITIALIZATION ] Installing Rust...
wsl -d Ubuntu -- bash -c "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o /tmp/rustup.sh && sh /tmp/rustup.sh -y --default-toolchain stable"
echo [ INITIALIZATION ] Installing Zig and cargo-zigbuild...
wsl -d Ubuntu -u root -- bash -c "apt-get install -y -qq zig"
wsl -d Ubuntu -- bash -c "~/.cargo/bin/cargo install --locked cargo-zigbuild"
echo.
echo. Build from a copy in the Linux file system (~), not from /mnt/c or /mnt/d:
echo. it is much faster.
echo. Compilez depuis une copie dans le système de fichiers Linux (~), pas depuis
echo. /mnt/c ou /mnt/d : c'est bien plus rapide.
call :Done
goto Dev_menu

:Dev_MSYS2
:: MinGW-w64 64 bits, CMake et Ninja, pour compiler du C et du C++ natif.
start "" "https://www.msys2.org/"
echo. 1. Install MSYS2 (default folder: C:\msys64).
echo. 2. Open "MSYS2 MSYS" from the Start menu and update it: pacman -Syu
echo.    If the window closes, open it again and run the same command.
echo. 3. Install the 64-bit compiler, CMake and Ninja:
echo.    pacman -S --needed mingw-w64-x86_64-gcc mingw-w64-x86_64-cmake mingw-w64-x86_64-ninja
echo. 4. Optional: add its mingw64\bin folder to the PATH with [12].
pause
goto Dev_menu

:Dev_SSH
:: Tutoriel seul : activer un serveur SSH touche aux services, au pare-feu et aux
:: droits, trop fragile pour être automatisé.
cls
echo. Enable the SSH server (OpenSSH) / Activer le serveur SSH
echo.
echo. 1. Install it: Settings › System › Optional features › Add a feature,
echo.    "OpenSSH Server".
echo. 2. Start it with Windows: services.msc › "OpenSSH SSH Server", startup type
echo.    Automatic, Start, OK.
echo. 3. Firewall: its inbound rule "OpenSSH SSH Server (sshd)" on port 22 is created
echo.    with it. Check that it is enabled: Windows Defender Firewall › Advanced settings.
echo. 4. Connect from another machine: ssh user@ip-address-of-this-pc
echo.    ipconfig shows the IP address; the password is the Windows account's.
echo. 5. Optional, a key instead of the password: paste the public key into
echo.    %USERPROFILE%\.ssh\authorized_keys. For an administrator account, Windows
echo.    reads C:\ProgramData\ssh\administrators_authorized_keys instead, which only
echo.    SYSTEM and Administrators may access.
echo. 6. Disable it: services.msc › "OpenSSH SSH Server", Stop, startup type Disabled;
echo.    or uninstall it from Optional features.
echo.
echo. The SSH client (ssh command) is a separate feature, "OpenSSH Client", installed
echo. with Windows. If it is missing: same place as step 1.
pause
goto Dev_menu

:Dev_RepoSize
:: Taille donnée par l'API GitHub (champ size, en Ko) : tout l'historique git, sans
:: cloner. Accepte une URL complète ou « owner/repo ». L'adresse passe par une
:: variable d'environnement, pour qu'une apostrophe ne casse pas la commande.
set "REPO_URL="
set /p "REPO_URL=GitHub repository, URL or owner/repo / Dépôt GitHub : "
if not defined REPO_URL goto Dev_menu
call :Ansi
powershell -NoProfile -Command ^
 "$repoPath = $env:REPO_URL.Trim() -replace '^https?://github\.com/', '' -replace '/$', '' -replace '\.git$', '';" ^
 "try { $repo = Invoke-RestMethod -UseBasicParsing -Uri ('https://api.github.com/repos/' + $repoPath) -Headers @{ 'User-Agent' = 'lain.bat' };" ^
 "  '{0}: {1:N2} MB (whole git history)' -f $repoPath, ($repo.size / 1024) }" ^
 "catch { 'Repository not found, private, or GitHub API quota exceeded (60 requests per hour).' }"
call :Utf8
pause
goto Dev_menu

:: --- SOUS-ROUTINES ---------------------------------------------------------

:: Lit un choix de menu dans %RESPONSE% : vide si rien n'est tapé (set /p garderait
:: sinon le choix précédent), et "01" vaut "1", comme affiché.
:ReadMenuChoice
set "RESPONSE="
set /p "RESPONSE=Choose an option / Choisissez une option : "
:: Sur une ligne à part : %RESPONSE:~0,1% casse la ligne si RESPONSE est vide.
if not defined RESPONSE goto :eof
if "%RESPONSE:~0,1%"=="0" set "RESPONSE=%RESPONSE:~1%"
goto :eof

:: Redemande tant que la réponse n'est pas l'un des caractères de %2.
:: Usage : call :AskChoice "message :" YNR    -> réponse dans %RESPONSE%
:AskChoice
setlocal EnableDelayedExpansion
set "prompt=%~1"
set "valid=%~2"
:AskChoice_Loop
set "RESPONSE="
set /p "RESPONSE=%prompt% "
if not defined RESPONSE goto AskChoice_Retry
set "matched="
for /l %%i in (0,1,50) do (
    if not defined matched (
        set "c=!valid:~%%i,1!"
        if not "!c!"=="" if /i "!RESPONSE!"=="!c!" set "matched=1"
    )
)
if defined matched goto AskChoice_Done
:AskChoice_Retry
call :InvalidChoice
goto AskChoice_Loop
:AskChoice_Done
endlocal & set "RESPONSE=%RESPONSE%"
goto :eof

:InvalidChoice
echo Invalid choice / Choix invalide
pause
goto :eof

:: Message affiché à la fin d'une opération.
:Done
echo [OK] Done / Terminé.
pause
goto :eof

:: Bascule de page de code : plusieurs outils externes (PowerShell, etc.)
:: s'affichent mal sous la page UTF-8 (65001) utilisée par ce script.
:Ansi
chcp 437 >nul
goto :eof

:Utf8
chcp 65001 >nul
goto :eof

:: Télécharge un fichier dans %Temp%, l'exécute, puis le supprime.
:: Usage : call :FetchRunDelete "<url>" "<nom local>"
:FetchRunDelete
call :FetchOnly "%~1" "%~2" "%Temp%"
if errorlevel 1 goto :eof
call "%Temp%\%~2"
del "%Temp%\%~2" >nul 2>&1
goto :eof

:: Télécharge un fichier dans un dossier donné sans l'exécuter ; affiche
:: une erreur et renvoie errorlevel 1 si le téléchargement échoue.
:: -f : une réponse d'erreur (404...) fait échouer curl au lieu d'être
:: enregistrée comme si c'était le fichier.
:: Usage : call :FetchOnly "<url>" "<nom local>" "<dossier>"
:FetchOnly
curl -f -s -L -o "%~3\%~2" "%~1"
if errorlevel 1 (
    del "%~3\%~2" >nul 2>&1
    echo [!] Download failed / Échec du téléchargement : %~1
    pause
    exit /b 1
)
goto :eof

:: Télécharge un fichier à côté de l'ancien, puis le remplace : en cas d'échec,
:: l'ancienne version reste. Affiche le résultat sans s'arrêter, pour enchaîner
:: plusieurs fichiers.
:: Usage : call :FetchReplace "<url>" "<nom local>" "<dossier>"
:FetchReplace
curl -f -s -L -o "%~3\%~2.part" "%~1"
if errorlevel 1 (
    del "%~3\%~2.part" >nul 2>&1
    echo [!] %~2 : download failed / échec du téléchargement
    goto :eof
)
move /y "%~3\%~2.part" "%~3\%~2" >nul 2>&1
if errorlevel 1 (
    del "%~3\%~2.part" >nul 2>&1
    echo [!] %~2 : open, not updated / ouvert, pas mis à jour
    goto :eof
)
echo [OK] %~2
goto :eof

:: Arrête un service et l'empêche de redémarrer.
:: Usage : call :ServiceDisable "<nom>"
:ServiceDisable
net stop "%~1" /y >nul 2>&1
sc config "%~1" start= disabled >nul 2>&1
goto :eof

:: Rend un service démarrable, puis le démarre : un service désactivé ne démarre pas.
:: Usage : call :ServiceEnable "<nom>" demand|auto
:ServiceEnable
sc config "%~1" start= %~2 >nul 2>&1
net start "%~1" >nul 2>&1
goto :eof

:: Met un fichier système hors service en le renommant en .bak.
:: Usage : call :FileDisable "<chemin>"
:FileDisable
takeown /F "%~1" >nul 2>&1
icacls "%~1" /grant:r "%USERNAME%:F" >nul 2>&1
ren "%~1" "%~n1.bak"
goto :eof

:: Rend son nom à un fichier mis hors service par :FileDisable.
:: Usage : call :FileRestore "<chemin d'origine>"
:FileRestore
takeown /F "%~dpn1.bak" >nul 2>&1
if exist "%~dpn1.bak" ren "%~dpn1.bak" "%~nx1"
goto :eof

:: Arrête et supprime le service Timer Resolution et l'ancien STR, avec l'exe
:: de ce dernier.
:RemoveTimerServices
for %%s in ("%SVC_TIMER_RESOLUTION%" "%SVC_TIMER_RESOLUTION_OLD%") do (
    net stop %%s /y >nul 2>&1
    sc delete %%s >nul 2>&1
)
del "%SystemRoot%\SetTimerResolutionService.exe" /f /q >nul 2>&1
goto :eof

:: Active ou désactive Ansel dans chaque dossier du pilote NVIDIA qui contient
:: NvCameraEnable.exe, puis affiche l'état obtenu.
:: Usage : call :AnselSet on|off
:AnselSet
setlocal
set "TOOL="
:: L'outil est dans le sous-dossier NvCamera des dossiers du pilote, ou directement
:: dans ceux d'Ansel.
for /d %%d in (
    "%SystemRoot%\System32\DriverStore\FileRepository\nv_dispi.inf*"
    "%SystemRoot%\System32\DriverStore\FileRepository\nv_dispig.inf*"
    "%SystemRoot%\System32\DriverStore\FileRepository\nvmdi.inf*"
    "%SystemRoot%\System32\DriverStore\FileRepository\nvami.inf*"
    "%ProgramFiles%\NVIDIA Corporation\Ansel\Tools"
    "%ProgramFiles%\NVIDIA Corporation\Ansel"
) do for %%e in ("%%~d\NvCamera\NvCameraEnable.exe" "%%~d\NvCameraEnable.exe") do if exist %%e (
    set "TOOL=%%~e"
    %%e %~1
)
if not defined TOOL (
    echo [!] NvCameraEnable.exe not found / introuvable.
    goto AnselSet_End
)
:: Sans argument, l'outil donne l'état : 0 si Ansel est désactivé.
set "ANSEL="
for /f %%i in ('"%TOOL%"') do set "ANSEL=%%i"
if "%ANSEL%"=="0" (echo Ansel: disabled / désactivé) else (echo Ansel: enabled / activé)
:AnselSet_End
endlocal
pause
goto :eof

:: État d'un outil pour [16] : DEV_OK est défini si la commande réussit.
:: Usage : call :DevCheck <commande> [argument]
:DevCheck
set "DEV_OK="
"%~1" %2 >nul 2>&1 && set "DEV_OK=1"
goto :eof

:: Variante pour un programme qu'on ne lance pas juste pour le tester (Android
:: Studio ouvrirait sa fenêtre) : DEV_OK est défini si le fichier existe.
:: Usage : call :DevCheckFile "<fichier>"
:DevCheckFile
set "DEV_OK="
if exist "%~1" set "DEV_OK=1"
goto :eof

:: Ligne du menu [16] suivie de l'état donné par :DevCheck ou :DevCheckFile, en
:: colonne. Pas de bloc entre parenthèses : celles des libellés le fermeraient.
:: Usage : call :DevLine "<libellé>"
:DevLine
set "DEV_LABEL=%~1                                        "
set "DEV_STATE=[MISSING / MANQUANT]"
if defined DEV_OK set "DEV_STATE=[OK]"
echo   %DEV_LABEL:~0,36%%DEV_STATE%
goto :eof
