# Run in PowerShell as Administrator.

# 1. Security events (4624 success, 4625 failure) for the test accounts, last 3 days
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625;StartTime=(Get-Date).AddDays(-3)} |
  ForEach-Object {
    $x=[xml]$_.ToXml(); $d=@{}
    $x.Event.EventData.Data | ForEach-Object { $d[$_.Name]=$_.'#text' }
    [pscustomobject]@{Time=$_.TimeCreated;ID=$_.Id;User=$d.TargetUserName;LogonType=$d.LogonType;SourceIP=$d.IpAddress;SubStatus=$d.SubStatus}
  } | Where-Object { $_.User -in 'SOC_project','fakeuser' } | Sort-Object Time | Format-Table -AutoSize

# 2. OpenSSH operational log: shows the source IP of each SSH attempt
Get-WinEvent -LogName "OpenSSH/Operational" -MaxEvents 100 |
  Where-Object { $_.Message -match 'Failed password|Accepted password' } |
  Select-Object TimeCreated,Message | Format-List
