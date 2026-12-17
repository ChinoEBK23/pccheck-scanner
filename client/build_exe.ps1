# Compila scanner.py + rules.json en un único .exe para Windows
# Requiere: pip install pyinstaller
pyinstaller --onefile --name pccheck_scanner --add-data "rules.json;." scanner.py
Write-Host "Listo: dist\pccheck_scanner.exe"
