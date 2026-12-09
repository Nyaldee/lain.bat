@echo off
:: Réseau réglé pour la latence : DNS Cloudflare, partages fermés, déchargements et
:: économies d'énergie des cartes coupés, liaisons réduites à l'essentiel, pile TCP
:: réglée. NetworkReset.bat défait tout, sauf le pare-feu.

:: La configuration netsh d'origine est copiée sur le bureau la première fois.
:: Pour la recharger : netsh -f "%USERPROFILE%\Desktop\Backup_Netsh.txt"
if not exist "%USERPROFILE%\Desktop\Backup_Netsh.txt" netsh dump > "%USERPROFILE%\Desktop\Backup_Netsh.txt"

:: Pile TCP/IP, Winsock et caches.
netsh int ip reset >nul 2>&1
netsh int ipv6 reset >nul 2>&1
netsh winsock reset >nul 2>&1
netsh int ip delete arpcache >nul 2>&1
ipconfig /flushdns >nul 2>&1

:: DNS Cloudflare sur les cartes connectées.
powershell -NoProfile -Command "Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex -ServerAddresses '1.1.1.1', '1.0.0.1' -ErrorAction SilentlyContinue }"

:: Pare-feu : découverte du réseau et partage de fichiers fermés (groupes nommés
:: selon la langue de Windows), entrées bloquées, sorties permises.
for %%g in (
    "Network Discovery" "Découverte du réseau"
    "File and Printer Sharing" "Partage de fichiers et d'imprimantes"
) do netsh advfirewall firewall set rule group=%%g new enable=No >nul 2>&1
netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound >nul 2>&1

:: Déchargements : sommes de contrôle gardées sauf IPv4 et UDP, ni LSO ni RSC,
:: RSS actif.
powershell -NoProfile -Command ^
 "Enable-NetAdapterChecksumOffload -Name '*' -ErrorAction SilentlyContinue;" ^
 "Disable-NetAdapterChecksumOffload -Name '*' -IpIPv4 -UdpIPv4 -UdpIPv6 -ErrorAction SilentlyContinue;" ^
 "Disable-NetAdapterLso -Name '*' -ErrorAction SilentlyContinue;" ^
 "Disable-NetAdapterRsc -Name '*' -ErrorAction SilentlyContinue;" ^
 "Enable-NetAdapterRss -Name '*' -ErrorAction SilentlyContinue"

:: Propriétés avancées des pilotes, sous leurs différents noms selon les marques.
:: Une propriété qu'une carte n'a pas est ignorée.
powershell -NoProfile -Command ^
 "$disabled = 'Ad Hoc QoS Mode', 'Adaptive Inter-Frame Spacing', 'L2HFForAdaptivity', 'Advanced EEE'," ^
 "  'ARP Offload', 'ARP Offload for WoWLAN', 'Classroom Mode', 'Protocol ARP Offload', 'Protocol NS Offload'," ^
 "  'AutoDetach', 'Auto Disable Gigabit', 'DMA Coalescing', 'D0 Packet Coalescing', 'Dynamic MIMO Power Save'," ^
 "  'EnableAdaptivity', 'EncapOverhead', 'FEC Mode', 'Link Stat on Interface Down', 'NetworkDirect Technology'," ^
 "  'PTP Hardware Timestamp', 'PTP Hardware Timetamp', 'RDMA Maximum VFs Enabled', 'RDMA VF Resource Profile'," ^
 "  'MDD Auto Reset VFs', 'Energy-Efficient Ethernet', 'Enable PME', 'Fat Channel Intolerant', 'Flow Control'," ^
 "  'Gigabit Lite', 'Green Ethernet', 'Human Presence Detection', 'Idle power down restriction'," ^
 "  'IPv4 Checksum Offload', 'Jumbo Frame', 'JumboPacket', 'Large Send Offload v2 (IPv4)'," ^
 "  'Large Send Offload v2 (IPv6)', 'TCP Checksum Offload (IPv4)', 'TCP Checksum Offload (IPv6)'," ^
 "  'UDP Checksum Offload (IPv4)', 'UDP Checksum Offload (IPv6)', 'TPC Enable', 'U-APSD support', 'IBSS Mode'," ^
 "  'Log Link State Event', 'MAC Randomization', 'Minimum Power Consumption', 'Multi-Channel Concurrent'," ^
 "  'Multimedia/Gaming Environment', 'NS Offload', 'NS Offload for WoWLAN', 'Power Saving Mode'," ^
 "  'Packet Coalescing', 'QoS Packet Tagging', 'QoS Support', 'Reduce Speed On Power Down'," ^
 "  'Sleep on WoWLAN Disconnect', 'Software Timestamp', 'System Idle Power Saver', 'VHT 2.4G'," ^
 "  'Wake on Link Settings', 'Wake on Magic Packet', 'Wake on Magic Packet From S5'," ^
 "  'Wake on magic packet when system is in the S0ix power state', 'Shutdown Wake-On-Lan'," ^
 "  'Wake on Pattern Match', 'Wake Up', 'Wake-Up Mode', 'XPress (TM) Technology';" ^
 "$values = @{ 'AdaptivityPara' = '0'; 'HLDiffForAdaptivity' = '0'; 'Gigabit PHY Mode' = 'Enabled'; 'Green Tx' = 'Off';" ^
 "  'MIMO Power Save Mode' = 'No SMPS'; 'Mixed Mode Protection' = 'CTS-to-self Enabled'; 'Preamble Mode' = 'Short';" ^
 "  'Priority & VLAN' = 'Enabled'; 'Packet Priority & VLAN' = 'Enabled'; 'Receive Side Scaling' = 'Enabled';" ^
 "  'Throughput Booster' = 'Enabled'; 'Transmit Power' = '5. Highest'; 'Tx Power Control' = 'Highest';" ^
 "  'VLAN ID' = '0'; 'Wait for Link' = 'Off' };" ^
 "foreach ($name in $disabled) { $values[$name] = 'Disabled' };" ^
 "foreach ($entry in $values.GetEnumerator()) { Set-NetAdapterAdvancedProperty -Name '*' -DisplayName $entry.Key -DisplayValue $entry.Value -ErrorAction SilentlyContinue };" ^
 "$default = 'Global BG Scan blocking', 'GTK rekeying for WoWLAN', 'Roaming Aggressiveness', 'Roam Tendency'," ^
 "  'Roaming Decision', 'Roaming Policy', 'Roaming Sensitivity', 'Roaming Sensitivity Level';" ^
 "Reset-NetAdapterAdvancedProperty -Name '*' -DisplayName $default -ErrorAction SilentlyContinue"

:: Liaisons : toutes coupées, puis seuls IPv4, IPv6, le planificateur de paquets
:: QoS (ms_pacer) et le protocole utilisateur (ms_ndisuio) sont remis.
:: Après la coupure, Windows reconfigure les cartes pendant quelques secondes et
:: perd une liaison activée trop tôt, ms_pacer surtout. Chaque seconde, celles qui
:: manquent sont donc réactivées, jusqu'à deux vérifications de suite sans manque
:: (30 secondes au plus).
powershell -NoProfile -Command ^
 "Disable-NetAdapterBinding -Name '*' -AllBindings -ErrorAction SilentlyContinue;" ^
 "$wanted = 'ms_tcpip', 'ms_tcpip6', 'ms_pacer', 'ms_ndisuio';" ^
 "$stable = 0; $deadline = (Get-Date).AddSeconds(30);" ^
 "while ($stable -lt 2 -and (Get-Date) -lt $deadline) {" ^
 "  Start-Sleep -Seconds 1;" ^
 "  $missing = @(Get-NetAdapterBinding -Name '*' -ComponentID $wanted -ErrorAction SilentlyContinue | Where-Object { -not $_.Enabled });" ^
 "  if ($missing.Count) { $stable = 0; $missing | Enable-NetAdapterBinding -ErrorAction SilentlyContinue } else { $stable++ }" ^
 "}"

:: NetBIOS désactivé.
powershell -NoProfile -Command "Get-WmiObject Win32_NetworkAdapterConfiguration | ForEach-Object { $_.SetTcpipNetbios(2) } | Out-Null"

:: Pile TCP : un réglage par commande, car netsh rejette toute la commande si l'un
:: d'eux manque à la version de Windows.
for %%p in (
    "autotuninglevel=normal" "rss=enabled" "rsc=disabled" "ecncapability=enabled"
    "timestamps=enabled" "initialrto=2000" "fastopen=enabled"
) do netsh int tcp set global %%~p >nul 2>&1
netsh int tcp set supplemental template=Internet congestionprovider=DCTCP >nul 2>&1
:: Pas de regroupement des paquets UDP reçus (URO).
netsh int udp set global uro=disabled >nul 2>&1
netsh int ip set global taskoffload=enabled >nul 2>&1
powershell -NoProfile -Command ^
 "Set-NetOffloadGlobalSetting -PacketCoalescingFilter Disabled -ReceiveSideScaling Enabled -ReceiveSegmentCoalescing Disabled -ErrorAction SilentlyContinue;" ^
 "Set-NetTCPSetting -SettingName InternetCustom -InitialRto 2000 -ErrorAction SilentlyContinue;" ^
 "Set-NetTCPSetting -SettingName InternetCustom -MinRto 300 -ErrorAction SilentlyContinue"

:: Nouvelle adresse IP.
ipconfig /flushdns >nul 2>&1
ipconfig /release >nul 2>&1
ipconfig /renew >nul 2>&1

:: Registre : pas de bridage réseau du planificateur multimédia, NetBIOS et
:: partage de connexion coupés, ordre de résolution des noms (local, hosts, DNS,
:: NetBIOS), tampons de Winsock (AFD) et accusés de réception TCP immédiats.
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile" /v NetworkThrottlingIndex /t REG_DWORD /d 4294967295 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile" /v SystemResponsiveness /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters" /v EnableLMHOSTS /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\ControlSet001\Control\Network\SharedAccessConnection" /v EnableControl /t REG_DWORD /d 0 /f >nul 2>&1
for %%v in (
    "LocalPriority 4" "HostsPriority 5" "DnsPriority 6" "NetbtPriority 7"
) do for /f "tokens=1,2" %%a in (%%v) do (
    reg add "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\ServiceProvider" /v %%a /t REG_DWORD /d %%b /f >nul 2>&1
)
for %%v in (
    "DefaultSendWindow 1048576" "DefaultReceiveWindow 1048576" "DynamicSendBufferDisable 1"
    "BufferAlignment 1" "DoNotHoldNICBuffers 1" "DisableDirectAcceptEx 1"
    "DisableChainedReceive 1" "DisableRawSecurity 1" "IgnorePushBitOnReceives 1"
    "IgnoreOrderlyRelease 1" "DisableAddressSharing 1" "FastSendDatagramThreshold 1024"
    "FastCopyReceiveThreshold 1024"
) do for /f "tokens=1,2" %%a in (%%v) do (
    reg add "HKLM\SYSTEM\ControlSet001\Services\AFD\Parameters" /v %%a /t REG_DWORD /d %%b /f >nul 2>&1
)
for %%v in ("TcpAckFrequency 1" "TCPNoDelay 1" "TcpDelAckTicks 0") do for /f "tokens=1,2" %%a in (%%v) do (
    reg add "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" /v %%a /t REG_DWORD /d %%b /f >nul 2>&1
)
