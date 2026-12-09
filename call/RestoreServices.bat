@echo off
:: Remet les services de Windows à leur démarrage d'origine, y compris ceux que
:: DisableServices.bat et le menu Services de lain.bat désactivent. Un service
:: absent est ignoré. Prend effet au redémarrage.
:: Les services des logiciels tiers ne sont pas concernés : le script
:: « Backup Services.bat » du bureau remet l'état d'avant la première désactivation.

:: Automatique
for %%s in (
    AppXSvc AudioEndpointBuilder Audiosrv BFE BITS BrokerInfrastructure camsvc
    CDPSvc CoreMessagingRegistrar CryptSvc DcomLaunch Dhcp DiagTrack
    DispBrokerDesktopSvc Dnscache DPS DusmSvc edgeupdate EventLog EventSystem
    FontCache gpsvc InventorySvc iphlpsvc LanmanServer LanmanWorkstation LSM
    MapsBroker mpssvc nsi NVDisplay.ContainerLocalSystem PcaSvc Power ProfSvc
    RpcEptMapper RpcSs RtkAudioUniversalService SamSs Schedule SENS ShellHWDetection
    Spooler sppsvc StateRepository StorSvc SysMain SystemEventsBroker
    TextInputManagementService Themes TrkWks UserManager UsoSvc Wcmsvc whesvc
    WinDefend Winmgmt WlanSvc WpnService WSAIFabricSvc wscsvc WSearch
) do sc config "%%s" start= auto >nul 2>&1

:: Manuel
for %%s in (
    ADPSvc ALG AppIDSvc Appinfo AppMgmt AppReadiness ApxSvc AssignedAccessManagerSvc
    autotimesvc AxInstSV BDESVC BTAGService BthAvctpSvc bthserv CertPropSvc
    cloudidsvc COMSysApp CscService dcsvc defragsvc DeviceAssociationService
    DeviceInstall DevQueryBroker diagsvc DisplayEnhancementService DmEnrollmentSvc
    dmwappushservice dot3svc DsmSvc DsSvc EapHost edgeupdatem EFS embeddedmode
    EntAppSvc fdPHost FDResPub fhsvc FrameServer FrameServerMonitor GameInputSvc
    GraphicsPerfSvc hidserv hpatchmon HvHost icssvc IKEEXT InstallService
    IpxlatCfgSvc KeyIso KtmRm lfsvc LicenseManager lltdsvc lmhosts LocalKdc LxpSvc
    McmSvc McpManagementService MicrosoftEdgeElevationService midisrv MSDTC MSiSCSI
    msiserver NaturalAuthentication NcaSvc NcbService NcdAutoSetup Netlogon Netman
    netprofm NetSetupSvc NgcCtnrSvc NgcSvc NlaSvc PeerDistSvc perceptionsimulation
    PerfHost PhoneSvc pla PlugPlay PolicyAgent PrintDeviceConfigurationService
    PrintNotify PrintScanBrokerService PushToInstall QWAVE RasAuto RasMan
    refsdedupsvc RetailDemo RmSvc RpcLocator SCardSvr ScDeviceEnum SCPolicySvc
    SDRSVC seclogon SecurityHealthService SEMgrSvc Sense SensorDataService
    SensorService SensrSvc SessionEnv SharedAccess smphost SmsRouter SNMPTrap
    SSDPSRV SstpSvc StiSvc svsvc swprv TabletInputService TapiSrv TermService
    TieringEngineService TimeBrokerSvc TokenBroker TroubleshootingSvc
    TrustedInstaller UmRdpService upnphost VaultSvc vds vmicguestinterface
    vmicheartbeat vmickvpexchange vmicrdv vmicshutdown vmictimesync vmicvmsession
    vmicvss VSS W32Time WaaSMedicSvc WalletService WarpJITSvc wbengine WbioSrvc
    wcncsvc WdiServiceHost WdiSystemHost WdNisSvc WebClient webthreatdefsvc Wecsvc
    WEPHOSTSVC wercplsupport WerSvc WFDSConMgrSvc WiaRpc WinHttpAutoProxySvc WinRM
    wisvc wlidsvc wlpasvc WManSvc wmiApSrv WMPNetworkSvc workfolderssvc WpcMonSvc
    WPDBusEnum wuauserv wuqisvc WwanSvc XblAuthManager XblGameSave XboxGipSvc
    XboxNetApiSvc ZTHELPER
) do sc config "%%s" start= demand >nul 2>&1

:: Désactivé, comme dans Windows
for %%s in (
    AppVClient DialogBlockingService MsKeyboardFilter NetTcpPortSharing RemoteAccess
    RemoteRegistry shpamsvc ssh-agent tzautoupdate UevAgentService
) do sc config "%%s" start= disabled >nul 2>&1

:: Pilotes : 1 = au démarrage du système, 2 = automatique.
call :SetStart cdrom 1
call :SetStart beep 1
call :SetStart ndu 2

:: Services protégés, que sc config ne peut pas modifier : Delivery Optimization,
:: System Guard, synchronisation des comptes (automatique) ; licences du Microsoft
:: Store et presse-papiers (manuel).
for %%s in (DoSvc SgrmBroker OneSyncSvc) do call :SetStart %%s 2
for %%s in (ClipSVC cbdhsvc) do call :SetStart %%s 3

exit /b

:: Écrit le démarrage d'un service dans le registre, s'il existe.
:: Usage : call :SetStart "<service>" <valeur>
:SetStart
reg query "HKLM\SYSTEM\CurrentControlSet\Services\%~1" >nul 2>&1 || goto :eof
reg add "HKLM\SYSTEM\CurrentControlSet\Services\%~1" /v Start /t REG_DWORD /d %2 /f >nul 2>&1
goto :eof