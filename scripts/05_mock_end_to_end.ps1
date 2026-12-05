# Run from: cci-platform\integrated.  MOCK DATA ONLY (no AWS at all). Starts a throwaway backend in mock mode, plays S1, S2, S3
# through detect -> incident -> approve -> verify, and stops it.  Expected: three lines ending in "resolved".
$env:SNAPSHOT_SOURCE="mock"; $env:REMEDIATION_MODE="mock"; $env:DEMO_ENDPOINTS="true"
$env:ADMIN_PASSWORD="Mock-Passw0rd!"; $env:JWT_SECRET="mock-secret"; $env:CCI_DB_PATH="$env:TEMP\cci_mock.db"
Remove-Item $env:CCI_DB_PATH -ErrorAction SilentlyContinue
$p = Start-Process python -ArgumentList "-m","cci.backend","--port","8099" -PassThru -WindowStyle Hidden
Start-Sleep 3
try {
  $B="http://127.0.0.1:8099"
  $tok=(Invoke-RestMethod -Method Post "$B/auth/login" -ContentType "application/json" -Body (@{username="admin";password="Mock-Passw0rd!"}|ConvertTo-Json)).access_token
  $h=@{Authorization="Bearer $tok"}
  foreach ($s in "S1","S2","S3") {
    Invoke-RestMethod -Method Post "$B/demo/reset" -Headers $h | Out-Null
    $r = Invoke-RestMethod -Method Post "$B/demo/scenarios/$s" -Headers $h
    $a = Invoke-RestMethod -Method Post "$B/incidents/$($r.incident_id)/approve-fix" -Headers $h -ContentType "application/json" -Body '{"confirm":true}'
    "$s -> $($r.change_type) score $($r.score) $($r.level) -> $($a.status)"
  }
} finally { Stop-Process -Id $p.Id -Force }
