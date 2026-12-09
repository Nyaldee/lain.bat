@echo off
:: Inscrit un navigateur portable parmi les applications par défaut de Windows. Il
:: n'est pas imposé : il devient seulement proposé, et c'est dans la page des
:: Paramètres ouverte à la fin qu'on le choisit.
:: À placer à côté de l'exe ; pour un autre navigateur, changer NAME et APP.
setlocal
set "NAME=LibreWolf"
set "APP=%~dp0LibreWolf-Portable.exe"
set "CLIENT=HKLM\SOFTWARE\Clients\StartMenuInternet\%NAME%"
set "CLASSES=HKLM\SOFTWARE\Classes"

if not exist "%APP%" (
    echo [!] "%APP%" not found / introuvable : modifiez APP dans ce script.
    pause
    exit /b 1
)
fltmc >nul 2>&1
if errorlevel 1 (
    echo [!] Run as administrator / Lancez ce script en administrateur.
    pause
    exit /b 1
)

:: Le navigateur et ses capacités.
reg add "HKLM\SOFTWARE\RegisteredApplications" /v "%NAME%" /d "Software\Clients\StartMenuInternet\%NAME%\Capabilities" /f >nul 2>&1
reg add "%CLIENT%" /ve /d "%NAME%" /f >nul 2>&1
reg add "%CLIENT%" /v ApplicationIcon /d "%APP%,0" /f >nul 2>&1
reg add "%CLIENT%\DefaultIcon" /ve /d "%APP%,0" /f >nul 2>&1
reg add "%CLIENT%\shell\open\command" /ve /d "\"%APP%\"" /f >nul 2>&1
reg add "%CLIENT%\Capabilities" /v ApplicationName /d "%NAME%" /f >nul 2>&1
reg add "%CLIENT%\Capabilities" /v ApplicationDescription /d "%NAME% Browser" /f >nul 2>&1
reg add "%CLIENT%\Capabilities" /v ApplicationCompany /d "%NAME% Community" /f >nul 2>&1
reg add "%CLIENT%\Capabilities" /v ApplicationIcon /d "%APP%,0" /f >nul 2>&1
reg add "%CLIENT%\Capabilities\StartMenu" /v StartMenuInternet /d "%NAME%" /f >nul 2>&1

:: Fichiers, liens et types MIME qu'il sait ouvrir.
for %%e in (.atom .htm .html .mht .mhtml .rss .shtml .xht .xhtml) do (
    reg add "%CLIENT%\Capabilities\FileAssociations" /v %%e /d "%NAME%HTML" /f >nul 2>&1
)
reg add "%CLIENT%\Capabilities\FileAssociations" /v .pdf /d "%NAME%PDF" /f >nul 2>&1
for %%p in (http https ftp mailto webcal) do (
    reg add "%CLIENT%\Capabilities\URLAssociations" /v %%p /d "%NAME%URL" /f >nul 2>&1
)
reg add "%CLIENT%\Capabilities\MIMEAssociations" /v application/pdf /d "%NAME%PDF" /f >nul 2>&1
reg add "%CLIENT%\Capabilities\MIMEAssociations" /v text/html /d "%NAME%HTML" /f >nul 2>&1

:: Les trois types de fichier du navigateur : page HTML, PDF et lien.
reg add "%CLASSES%\%NAME%HTML" /ve /d "HTML File (%NAME%)" /f >nul 2>&1
reg add "%CLASSES%\%NAME%HTML" /v "Content Type" /d text/html /f >nul 2>&1
reg add "%CLASSES%\%NAME%PDF" /ve /d "PDF File (%NAME%)" /f >nul 2>&1
reg add "%CLASSES%\%NAME%PDF" /v "Content Type" /d application/pdf /f >nul 2>&1
reg add "%CLASSES%\%NAME%URL" /ve /d "URL:%NAME%" /f >nul 2>&1
reg add "%CLASSES%\%NAME%URL" /v "URL Protocol" /d "" /f >nul 2>&1
reg add "%CLASSES%\%NAME%URL" /v "Content Type" /d application/x-mswinurl /f >nul 2>&1
for %%t in (HTML PDF URL) do (
    reg add "%CLASSES%\%NAME%%%t\DefaultIcon" /ve /d "%APP%,0" /f >nul 2>&1
    reg add "%CLASSES%\%NAME%%%t\shell\open\command" /ve /d "\"%APP%\" \"%%1\"" /f >nul 2>&1
)

start ms-settings:defaultapps
echo [OK] Choose %NAME% in Default apps / Choisissez %NAME% dans Applications par défaut.
pause
