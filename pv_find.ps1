$vaultType = [Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]
$vault = [Activator]::CreateInstance($vaultType)
$all = $vault.RetrieveAll()
"Total entries in vault: $($all.Count)"
$all | Where-Object { $_.Resource -match 'Asphalt|Gameloft|GAIA|GLUID|0pp20fcewvvtj' -or $_.UserName -match 'Asphalt|Gameloft|GAIA|GLUID|0pp20fcewvvtj' } | ForEach-Object {
  "MATCH resource=$($_.Resource) user=$($_.UserName)"
}
