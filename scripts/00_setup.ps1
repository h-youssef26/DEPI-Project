# Run from: cci-platform\integrated     (installs dependencies into YOUR existing venv; creates .env if missing)
# Activate your venv first, e.g.  ..\AWS-CONF\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
if (-not (Test-Path .env)) { Copy-Item .env.example .env; Write-Host "Created .env - edit ADMIN_PASSWORD and JWT_SECRET before starting." }
