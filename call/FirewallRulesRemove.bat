@echo off
:: Retire les règles « Block <ip> » posées par FirewallRulesAdd.bat. Une règle
:: absente est ignorée. %URL_IP_LIST% vient de lain.bat.

curl -f -s -L -o "%Temp%\BlockedIPs.txt" "%URL_IP_LIST%"
if errorlevel 1 (
    del "%Temp%\BlockedIPs.txt" >nul 2>&1
    echo [!] Download failed / Échec du téléchargement : %URL_IP_LIST%
    exit /b 1
)

for /f "usebackq delims=" %%a in ("%Temp%\BlockedIPs.txt") do (
    netsh advfirewall firewall delete rule name="Block %%a" >nul 2>&1
)

del "%Temp%\BlockedIPs.txt" >nul 2>&1
