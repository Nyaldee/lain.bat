@echo off
:: Ajoute au fichier hosts une ligne « 0.0.0.0 <domaine> » pour chaque domaine de
:: BlockedHosts.txt qui n'y est pas encore. %URL_HOSTS_LIST% vient de lain.bat.

curl -f -s -L -o "%Temp%\BlockedHosts.txt" "%URL_HOSTS_LIST%"
if errorlevel 1 (
    del "%Temp%\BlockedHosts.txt" >nul 2>&1
    echo [!] Download failed / Échec du téléchargement : %URL_HOSTS_LIST%
    exit /b 1
)

:: Comparaison sur la ligne entière, sans tenir compte des espaces autour.
powershell -NoProfile -Command ^
 "$hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts';" ^
 "$lines = @(Get-Content $hosts);" ^
 "$present = $lines | ForEach-Object { $_.Trim() };" ^
 "$wanted = Get-Content (Join-Path $env:Temp 'BlockedHosts.txt') | ForEach-Object { '0.0.0.0 ' + $_.Trim() };" ^
 "$missing = $wanted | Where-Object { $present -notcontains $_ };" ^
 "Set-Content $hosts -Value ($lines + $missing) -Encoding Default"

del "%Temp%\BlockedHosts.txt" >nul 2>&1
