# AD computer usage report. Run as the signed-in user from a Windows logon GPO.
$domain = '@@domain@@'
$target = '@@computer@@'
$account = '@@username@@'
if ($env:USERDOMAIN -ne $domain -or $env:USERDOMAIN -eq $env:COMPUTERNAME) { return }
if ($target -and $env:COMPUTERNAME -ne $target) { return }
if ($account -and $env:USERNAME -ne $account) { return }

$serial = ''
try {
    $serial = (Get-CimInstance -ClassName Win32_BIOS -Property SerialNumber -OperationTimeoutSec 3 -ErrorAction Stop).SerialNumber
} catch {
    # Serial number is optional.
}
$body = @{
    domain = $env:USERDOMAIN
    computer = $env:COMPUTERNAME
    username = $env:USERNAME
    serial = $serial
} | ConvertTo-Json -Compress
$request = @{
    Uri = '@@url@@'
    Method = 'Post'
    Headers = @{ 'X-Checkin-Token' = '@@key@@' }
    ContentType = 'application/json; charset=utf-8'
    Body = [Text.Encoding]::UTF8.GetBytes($body)
    TimeoutSec = 5
    MaximumRedirection = 0
    ErrorAction = 'Stop'
}
foreach ($delay in 0, 10, 30) {
    if ($delay) { Start-Sleep -Seconds $delay }
    try {
        $null = Invoke-RestMethod @request
        return
    } catch {
        if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -lt 500) { break }
    }
}
Write-Warning 'Computer login report failed; retry at next sign-in.'
