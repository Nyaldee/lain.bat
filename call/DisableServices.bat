@echo off
:: Désactive les services de Windows inutiles sur un PC de jeu, puis ceux des
:: logiciels tiers (constructeurs, périphériques, utilitaires, adwares). Un service
:: absent est ignoré. Prend effet au redémarrage ; RestoreServices.bat remet ceux de
:: Windows à leur démarrage d'origine.
:: Le journal d'événements (EventLog) se désactive à part, depuis le menu Services
:: de lain.bat : certains anti-triches et installateurs en ont besoin.

:: --- Windows -----------------------------------------------------------------

:: Lecteur CD/DVD, et sa lecture automatique
call :Disable cdrom
reg add "HKLM\SYSTEM\CurrentControlSet\Services\cdrom" /v AutoRun /t REG_DWORD /d 0 /f >nul 2>&1
:: Spot Verifier : démarrage manuel
call :SetStart svsvc 3
:: Bip du haut-parleur système
call :Disable beep
:: Windows Health and Optimized Experiences
call :Disable whesvc
:: Windows AI Fabric
call :Disable WSAIFabricSvc
:: Network Data Usage (pilote)
call :Disable ndu
:: Connected User Experiences and Telemetry
call :Disable DiagTrack
:: Function Discovery Provider Host
call :Disable fdPHost
:: Data Usage
call :Disable DusmSvc
:: Remote Access Connection Manager
call :Disable RasMan
:: Secure Socket Tunneling Protocol
call :Disable SstpSvc
:: AVCTP (Bluetooth audio)
call :Disable BthAvctpSvc
:: Device Setup Manager
call :Disable DsmSvc
:: Downloaded Maps Manager
call :Disable MapsBroker
:: Credential Manager
call :Disable VaultSvc
:: Device Management Enrollment
call :Disable DmEnrollmentSvc
:: Device Management WAP Push
call :Disable dmwappushservice
:: Diagnostic Policy Service
call :Disable DPS
:: Display Enhancement Service
call :Disable DisplayEnhancementService
:: Distributed Link Tracking Client
call :Disable TrkWks
:: Geolocation Service
call :Disable lfsvc
:: Microsoft Account Sign-in Assistant
call :Disable wlidsvc
:: Microsoft Passport Container
call :Disable NgcCtnrSvc
:: Microsoft Store Install Service
call :Disable InstallService
:: Print Spooler
call :Disable Spooler
:: Program Compatibility Assistant
call :Disable PcaSvc
:: Secondary Logon
call :Disable seclogon
:: SSDP Discovery
call :Disable SSDPSRV
:: SysMain (Superfetch)
call :Disable SysMain
:: Themes
call :Disable Themes
:: Touch Keyboard and Handwriting Panel
call :Disable TabletInputService
:: Windows Image Acquisition (WIA)
call :Disable StiSvc
:: Windows Management Service
call :Disable WManSvc
:: Windows Search
call :Disable WSearch
:: Workstation et Server (partage de fichiers)
call :Disable LanmanWorkstation
call :Disable LanmanServer
:: Xbox Accessory Management
call :Disable XboxGipSvc
:: Shell Hardware Detection (lecture automatique des périphériques amovibles)
call :Disable ShellHWDetection
:: Human Interface Device Service (touches multimédia)
call :Disable hidserv
:: Windows Error Reporting
call :Disable WerSvc
:: Phone Service
call :Disable PhoneSvc
:: Retail Demo
call :Disable RetailDemo
:: System Event Notification Service
call :Disable SENS
:: COM+ Event System : manuel, la copie de volumes (VSS) en a besoin
call :SetStart EventSystem 3

:: Services protégés, que sc config ne peut pas modifier : Delivery Optimization,
:: Client License Service (licences du Microsoft Store), Clipboard User Service,
:: System Guard Runtime Monitor Broker, synchronisation des comptes (OneSyncSvc).
for %%s in (DoSvc ClipSVC cbdhsvc SgrmBroker OneSyncSvc) do call :SetStart %%s 4

:: Laissés actifs, car les désactiver casse quelque chose :
::   TimeBrokerSvc         Planificateur de tâches, Sécurité Windows, Windows Update
::   gpsvc                 erreurs ETW et WMI, bugs visibles
::   WdiSystemHost         sessions ETW orphelines (erreur 0xC0000188)
::   PlugPlay              soupçonné d'un écran bleu (Genshin Impact)
::   LicenseManager        Windows Defender
::   AppXSvc               menu Personnalisation, Flow Launcher
::   UdkUserSvc            recherche du menu Démarrer
::   netprofm              Windows depuis la build 22621.105
::   Dnscache              Internet dans VirtualBox
::   WlanSvc, RmSvc        Wi-Fi
::   CDPSvc, CDPUserSvc, TokenBroker, KeyIso, NcbService : son des notifications
::   BITS, UsoSvc, WpnService, WpnUserService, DeviceInstall, lmhosts, iphlpsvc

:: --- Logiciels tiers ---------------------------------------------------------

:: Accès à distance et streaming
for %%s in (Parsec LeapService TeamViewer AnyDesk) do call :Disable "%%~s"

:: Antivirus et utilitaires préinstallés
for %%s in (
    "McAfee WebAdvisor" Avira.ServiceHost AviraOptimizerHost "Avast Tools"
    aswToolsSvc aswbIDSAgent "AVG TuneUp" WildTangentService MyWinLockerService
    ePowerSvc ETDCtrlService
) do call :Disable "%%~s"

:: Adobe, Wondershare, Nero, CyberLink, Corel
for %%s in (
    AdobeUpdateService AdobeARMservice AGSService "Wondershare InstallAssist"
    "Wondershare Helper Compact" NeroUpdate "CyberLink PowerDVD Service"
    "Corel License Validation Service" "Corel Update Helper"
) do call :Disable "%%~s"

:: Mises à jour et rapports des navigateurs (Brave, Google, Mozilla, Edge, Bing)
for %%s in (
    BraveElevationService gupdate gupdatem GoogleCrashHandler GoogleCrashHandler64
    GoogleChromeElevationService GoogleUpdate GoogleSoftwareReporterTool
    MozillaMaintenance MicrosoftEdgeElevationService edgeupdate edgeupdatem
    BingDesktopUpdate
) do call :Disable "%%~s"

:: ASUS
for %%s in (
    ArmouryCrateService asComSvc asus asusm AsusCertService AsusROGLSLService
    LightingService "ROG Live Service" ASUSSoftwareManager ASUSSwitch
    ASUSSystemAnalysis ASUSSystemDiagnosis
) do call :Disable "%%~s"

:: MSI
for %%s in (MSI_Central_Service MSI_Companion_Service) do call :Disable "%%~s"

:: Lenovo
for %%s in (
    ImControllerService LenovoUtility LSCNotify LnvAgent
    Lenovo.Modern.ImController Lenovo.Modern.ImController.PluginHost.CompanionApp
    Lenovo.Modern.ImController.PluginHost.Device
) do call :Disable "%%~s"

:: Dell et Alienware
for %%s in (
    SupportAssistAgent DellUpService AWCCService AWCCConsoleService DataVault
    DellCustomerConnect Dell.Foundation.Agent nosGetPlusHelper
) do call :Disable "%%~s"

:: HP
for %%s in (
    HPDevHealthService HpTouchpointAnalyticsService HPSFService HPAppHelperCap
    HPDiagsCap HPNetworkCap HPOmenCap HPSysInfoCap HPPrintScanDoctorService
) do call :Disable "%%~s"

:: Razer (Synapse, Game Manager et RzActionSvc restent actifs)
for %%s in (
    "Razer Chroma SDK Server" "Razer Chroma SDK Service" "Razer Chroma Stream Server"
    "Razer Update Service" RzKLService RzThxSrv "Razer Game Scanner"
) do call :Disable "%%~s"

:: Corsair
for %%s in (
    CorsairService CorsairGamingAudioConfig CorsairLLAccessService CorsairVBusDriver
) do call :Disable "%%~s"

:: Logitech, SteelSeries, Gigabyte
for %%s in (
    logi_lamparray_service LGHUBUpdaterService "SteelSeries Engine" GvLedService
    GigabyteUpdateService nebula
) do call :Disable "%%~s"

:: Jeux et logiciels secondaires (le service Steam reste actif)
for %%s in (
    EABackgroundService UplayService EpicOnlineServices RTCore64 RTCore32
    DiscordSystemHelper WifiAutoInstallSrv VBoxSDS
) do call :Disable "%%~s"

:: Cloud et synchronisation
for %%s in (DropboxUpdate OneDriveUpdater) do call :Disable "%%~s"

:: Intel
for %%s in (
    IntelTelemetryService "Intel(R) Dynamic Tuning Service" "Intel(R) Telemetry Service"
    DSAService "Intel(R) SUR QC Software Asset Manager"
    "Intel(R) Capability Licensing Service TCP IP Interface"
) do call :Disable "%%~s"

:: Audio (Realtek, Nahimic, DTS, Dolby)
for %%s in (
    RtkAudioUniversalService NahimicService A-Volute.NahimicSrv DTSAPO3Service
    DolbyDAXAPI
) do call :Disable "%%~s"

:: Outils de « nettoyage » et d'optimisation
for %%s in (
    CCleanerPerformanceOptimizerService IObitUnSvr ASCService DriverBoosterService
    SmartDefragService GlaryService
) do call :Disable "%%~s"

:: Autres services constructeurs
for %%s in (
    "Killer Network Service" "Amazon Assistant Service" eSupportUpdater
    "eSupport Undelete"
) do call :Disable "%%~s"

:: Barres d'outils, adwares et injecteurs de navigateur
for %%s in (
    ApnUpdater APNMCP AskUpdate YahooAUService YahooUpdater BingSvc SearchAppSvc
    CltMngSvc CltMngSvcSvc MyWebSearchService BrowserAssistant UpdateMgr
    SoftwareUpdateService AppHelperSvc BrowserManager SearchProtectService
    LavasoftTcpService WebCompanionSvc ConduitSearchSvc DealPlyLiveUpdateService
    BabylonService MindsparkService SweetLabsService LinkurySmartbarService
    SpigotUpdaterService
) do call :Disable "%%~s"

exit /b

:: --- Sous-routines -----------------------------------------------------------

:: Usage : call :Disable "<service>"
:Disable
sc config "%~1" start= disabled >nul 2>&1
goto :eof

:: Écrit le démarrage d'un service dans le registre, s'il existe : 2 = automatique,
:: 3 = manuel, 4 = désactivé.
:: Usage : call :SetStart "<service>" <valeur>
:SetStart
reg query "HKLM\SYSTEM\CurrentControlSet\Services\%~1" >nul 2>&1 || goto :eof
reg add "HKLM\SYSTEM\CurrentControlSet\Services\%~1" /v Start /t REG_DWORD /d %2 /f >nul 2>&1
goto :eof
