@echo off
chcp 65001 >nul
 title VigiaDNS - Diagnóstico da porta DNS
 echo Verificando quem está usando a porta 53...
 echo.
powershell -NoProfile -ExecutionPolicy Bypass -Command "$tcp=Get-NetTCPConnection -LocalPort 53 -ErrorAction SilentlyContinue; $udp=Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue; $ids=@($tcp.OwningProcess)+@($udp.OwningProcess) | Where-Object { $_ -and $_ -ne 0 } | Sort-Object -Unique; if(-not $ids){Write-Host 'Nenhum processo encontrado na porta 53.'} else {foreach($id in $ids){$p=Get-Process -Id $id -ErrorAction SilentlyContinue; Write-Host ('PID: '+$id+' | Processo: '+$p.ProcessName); Get-CimInstance Win32_Process -Filter ('ProcessId='+$id) | Select-Object -ExpandProperty ExecutablePath}}; Write-Host ''; Write-Host 'TCP:'; $tcp | Format-Table LocalAddress,LocalPort,State,OwningProcess -AutoSize; Write-Host 'UDP:'; $udp | Format-Table LocalAddress,LocalPort,OwningProcess -AutoSize"
 echo.
 echo Envie uma foto ou copie o resultado antes de encerrar qualquer processo.
 pause
