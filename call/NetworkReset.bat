@echo off
:: Remet le réseau dans l'état de Windows, en défaisant Network.bat. Le pare-feu
:: n'est pas touché, pour garder les règles de blocage du pistage.

:: Pile TCP/IP, Winsock et caches.
netsh int ip reset >nul 2>&1
netsh int ipv6 reset >nul 2>&1
netsh int tcp reset >nul 2>&1
netsh winsock reset >nul 2>&1
netsh int ip delete arpcache >nul 2>&1
ipconfig /flushdns >nul 2>&1

:: Réglages que "netsh int tcp reset" ne remet pas : algorithme de congestion,
:: regroupement des paquets UDP et TCP reçus.
netsh int tcp set supplemental template=Internet congestionprovider=cubic >nul 2>&1
netsh int udp set global uro=default >nul 2>&1
powershell -NoProfile -Command "Set-NetOffloadGlobalSetting -ReceiveSideScaling Enabled -ReceiveSegmentCoalescing Enabled -ErrorAction SilentlyContinue"

:: DNS et NetBIOS de nouveau donnés par le DHCP.
powershell -NoProfile -Command "Get-NetAdapter | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex -ResetServerAddresses -ErrorAction SilentlyContinue }"
powershell -NoProfile -Command "Get-WmiObject Win32_NetworkAdapterConfiguration | ForEach-Object { $_.SetTcpipNetbios(0) } | Out-Null"

:: Cartes réseau : propriétés avancées du pilote, et liaisons activées par défaut.
:: La remise à zéro redémarre les cartes, qui perdent une liaison activée trop
:: tôt : chaque seconde, celles qui manquent sont réactivées, jusqu'à deux
:: vérifications de suite sans manque (30 secondes au plus).
powershell -NoProfile -Command ^
 "Reset-NetAdapterAdvancedProperty -Name '*' -DisplayName '*' -ErrorAction SilentlyContinue;" ^
 "$wanted = 'ms_msclient', 'ms_server', 'ms_tcpip', 'ms_tcpip6', 'ms_pacer', 'ms_lltdio', 'ms_rspndr', 'ms_lldp';" ^
 "$stable = 0; $deadline = (Get-Date).AddSeconds(30);" ^
 "while ($stable -lt 2 -and (Get-Date) -lt $deadline) {" ^
 "  Start-Sleep -Seconds 1;" ^
 "  $missing = @(Get-NetAdapterBinding -Name '*' -ComponentID $wanted -ErrorAction SilentlyContinue | Where-Object { -not $_.Enabled });" ^
 "  if ($missing.Count) { $stable = 0; $missing | Enable-NetAdapterBinding -ErrorAction SilentlyContinue } else { $stable++ }" ^
 "}"

:: Registre : valeurs de Windows, ou valeurs retirées quand Windows n'en a pas.
reg add "HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters" /v EnableLMHOSTS /t REG_DWORD /d 1 /f >nul 2>&1
reg delete "HKLM\SYSTEM\ControlSet001\Control\Network\SharedAccessConnection" /v EnableControl /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\ServiceProvider" /v LocalPriority /t REG_DWORD /d 499 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\ServiceProvider" /v HostsPriority /t REG_DWORD /d 500 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\ServiceProvider" /v DnsPriority /t REG_DWORD /d 2000 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\ServiceProvider" /v NetbtPriority /t REG_DWORD /d 2001 /f >nul 2>&1
for %%v in (
    DefaultSendWindow DefaultReceiveWindow DynamicSendBufferDisable BufferAlignment
    DoNotHoldNICBuffers DisableDirectAcceptEx DisableChainedReceive DisableRawSecurity
    IgnorePushBitOnReceives IgnoreOrderlyRelease DisableAddressSharing
    FastSendDatagramThreshold FastCopyReceiveThreshold
) do reg delete "HKLM\SYSTEM\ControlSet001\Services\AFD\Parameters" /v %%v /f >nul 2>&1
for %%v in (TcpAckFrequency TCPNoDelay TcpDelAckTicks) do (
    reg delete "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" /v %%v /f >nul 2>&1
)

:: Nouvelle adresse IP.
ipconfig /release >nul 2>&1
ipconfig /renew >nul 2>&1
