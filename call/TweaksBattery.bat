@echo off
:: Économie d'énergie pour PC portable : remet les plans d'alimentation de Windows,
:: l'hibernation, le parcage des cœurs, la limitation de puissance, le tick dynamique
:: et les économies d'énergie des cartes réseau.

powercfg -restoredefaultschemes >nul 2>&1
powercfg /hibernate on >nul 2>&1

:: Hibernation et démarrage rapide.
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v HibernateEnabled /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v HibernateEnabledDefault /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power" /v HiberbootEnabled /t REG_DWORD /d 1 /f >nul 2>&1

:: Parcage des cœurs : de nouveau de 0 à 100 %.
for %%v in ("ValueMin 0" "ValueMax 100") do for /f "tokens=1,2" %%a in (%%v) do (
    reg add "HKLM\SYSTEM\ControlSet001\Control\Power\PowerSettings\54533251-82be-4824-96c1-47b60b740d00\0cc5b647-c1df-4637-891a-dec35c318583" /v %%a /t REG_DWORD /d %%b /f >nul 2>&1
)

:: Résolution du minuteur : une appli en arrière-plan qui demande une résolution
:: fine ne l'impose plus à tout le système (réglage de Windows 11). Le service
:: Timer Resolution ne vaut alors plus que pour lui-même : [07] le réinstalle.
reg delete "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel" /v GlobalTimerResolutionRequests /f >nul 2>&1

:: Veille moderne et limitation de puissance laissées à Windows.
reg delete "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v CsEnabled /f >nul 2>&1
reg delete "HKLM\SYSTEM\CurrentControlSet\Control\Power\PowerThrottling" /v PowerThrottlingOff /f >nul 2>&1

:: Vidéo optimisée pour la batterie ; Wi-Fi qui scanne moins ; pas de test de
:: connexion Internet (NCSI).
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\VideoSettings" /v VideoQualityOnBattery /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\WlanSvc\AnqpCache" /v DisableANQP /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\WlanSvc\Scan" /v ScanWhenAssociated /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet" /v EnableActiveProbing /t REG_DWORD /d 0 /f >nul 2>&1

:: Tick dynamique : le processeur peut de nouveau dormir entre deux interruptions.
bcdedit /deletevalue useplatformtick >nul 2>&1
bcdedit /set disabledynamictick No >nul 2>&1

:: Cartes réseau : économies d'énergie et déchargements de nouveau actifs.
powershell -NoProfile -Command ^
 "$enabled = 'ARP Offload', 'ARP Offload for WoWLAN', 'DMA Coalescing', 'Energy-Efficient Ethernet'," ^
 "  'Green Ethernet', 'Human Presence Detection', 'Idle power down restriction'," ^
 "  'Minimum Power Consumption', 'NS Offload', 'NS Offload for WoWLAN', 'Power Saving Mode'," ^
 "  'Reduce Speed On Power Down', 'System Idle Power Saver';" ^
 "foreach ($name in $enabled) { Set-NetAdapterAdvancedProperty -Name '*' -DisplayName $name -DisplayValue 'Enabled' -ErrorAction SilentlyContinue };" ^
 "Set-NetAdapterAdvancedProperty -Name '*' -DisplayName 'Gigabit PHY Mode' -DisplayValue 'Disabled' -ErrorAction SilentlyContinue;" ^
 "Enable-NetAdapterChecksumOffload -Name '*' -ErrorAction SilentlyContinue;" ^
 "Enable-NetAdapterLso -Name '*' -ErrorAction SilentlyContinue;" ^
 "Enable-NetAdapterRsc -Name '*' -ErrorAction SilentlyContinue"
