# Run from: cci-platform\integrated, in a SECOND terminal while 03_start_backend.ps1 is running.
# READ-ONLY against AWS (cci-collector). Expected: health ok; snapshot counts for your account; attack paths [] while the
# account is in its safe baseline; scan returns no changes on the first/identical run. Then open http://127.0.0.1:8000/ in a browser.
param([string]$User = "admin", [string]$Password = $env:CCI_ADMIN_PASSWORD, [string]$Base = "http://127.0.0.1:8000")
if (-not $Password) { $Password = Read-Host "ADMIN_PASSWORD" }
Invoke-RestMethod "$Base/health" | ConvertTo-Json
$tok = (Invoke-RestMethod -Method Post "$Base/auth/login" -ContentType "application/json" -Body (@{username=$User;password=$Password}|ConvertTo-Json)).access_token
$h = @{ Authorization = "Bearer $tok" }
"--- collect real snapshot (Part 1 collector + enrichment)"; Invoke-RestMethod -Method Post "$Base/snapshots/collect" -Headers $h | ConvertTo-Json -Depth 5
"--- attack paths now";            Invoke-RestMethod "$Base/snapshots/latest/attack-paths" -Headers $h | ConvertTo-Json -Depth 6
"--- scan for configuration changes"; Invoke-RestMethod -Method Post "$Base/scan" -Headers $h | ConvertTo-Json -Depth 6
"--- consume Part 1 events.db";   Invoke-RestMethod -Method Post "$Base/ingest/part1" -Headers $h | ConvertTo-Json -Depth 6
"--- stats";                   Invoke-RestMethod "$Base/stats" -Headers $h | ConvertTo-Json -Depth 3
"--- inventory";               (Invoke-RestMethod "$Base/resources" -Headers $h).counts | ConvertTo-Json
"--- changes (latest 10)";      (Invoke-RestMethod "$Base/changes?limit=10" -Headers $h).items | Select-Object severity,resource_type,resource_id,summary | Format-Table -AutoSize
"--- incidents";                  Invoke-RestMethod "$Base/incidents" -Headers $h | ConvertTo-Json -Depth 4
