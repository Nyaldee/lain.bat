@echo off
:: Bloque en sortie chaque adresse IP de pistage de BlockedIPs.txt, par une règle
:: de pare-feu « Block <ip> » ajoutée si elle n'existe pas déjà.
:: %URL_IP_LIST% vient de lain.bat.

curl -f -s -L -o "%Temp%\BlockedIPs.txt" "%URL_IP_LIST%"
if errorlevel 1 (
    del "%Temp%\BlockedIPs.txt" >nul 2>&1
    echo [!] Download failed / Échec du téléchargement : %URL_IP_LIST%
    exit /b 1
)

for /f "usebackq delims=" %%a in ("%Temp%\BlockedIPs.txt") do (
    netsh advfirewall firewall show rule name="Block %%a" >nul 2>&1 || netsh advfirewall firewall add rule name="Block %%a" dir=out action=block remoteip=%%a enable=yes >nul 2>&1
)

del "%Temp%\BlockedIPs.txt" >nul 2>&1
