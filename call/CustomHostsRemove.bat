@echo off
:: Retire du fichier hosts les lignes « 0.0.0.0 <domaine> » des domaines de
:: BlockedHosts.txt, et seulement elles. %URL_HOSTS_LIST% vient de lain.bat.

curl -f -s -L -o "%Temp%\BlockedHosts.txt" "%URL_HOSTS_LIST%"
if errorlevel 1 (
    del "%Temp%\BlockedHosts.txt" >nul 2>&1
    echo [!] Download failed / Échec du téléchargement : %URL_HOSTS_LIST%
    exit /b 1
)

:: Comparaison sur la ligne entière, sans tenir compte des espaces autour.
powershell -NoProfile -Command ^
 "$hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts';" ^
 "$blocked = Get-Content (Join-Path $env:Temp 'BlockedHosts.txt') | ForEach-Object { '0.0.0.0 ' + $_.Trim() };" ^
 "$kept = @(Get-Content $hosts) | Where-Object { $blocked -notcontains $_.Trim() };" ^
 "Set-Content $hosts -Value $kept -Encoding Default"

del "%Temp%\BlockedHosts.txt" >nul 2>&1
