# Windows central for the e2e test (Windows PowerShell 5.1, any account):
# list nearby unpaired LE devices, connect to the peer, discover GATT and
# read every readable characteristic. Prints RESULT OK on success.
#
#   powershell -ExecutionPolicy Bypass -File win-central.ps1 -Peer 52:54:00:5E:63:74
#
# Pairing is attempted unless -NoPair. Windows only pairs from an
# interactive user session: run as SYSTEM (e.g. through the guest agent)
# it reports "pair: status=Failed" without sending anything, and the
# encrypted test characteristics then fail to read, which is expected.
param([Parameter(Mandatory)][string]$Peer, [switch]$NoPair)
$ErrorActionPreference = 'Stop'
trap { "ERROR: $_"; break }
$target = $Peer
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
  $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and
  $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
function Await($op, [Type]$t) {
  $task = $asTask.MakeGenericMethod($t).Invoke($null, @($op))
  if (-not $task.Wait(60000)) { throw "timeout waiting for $($t.Name)" }
  $task.Result
}
[void][Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcher, Windows.Devices.Bluetooth, ContentType=WindowsRuntime]
[void][Windows.Devices.Bluetooth.BluetoothLEDevice, Windows.Devices.Bluetooth, ContentType=WindowsRuntime]
[void][Windows.Devices.Bluetooth.GenericAttributeProfile.GattDeviceServicesResult, Windows.Devices.Bluetooth, ContentType=WindowsRuntime]
[void][Windows.Storage.Streams.DataReader, Windows.Storage.Streams, ContentType=WindowsRuntime]

$ad = Await ([Windows.Devices.Bluetooth.BluetoothAdapter]::GetDefaultAsync()) ([Windows.Devices.Bluetooth.BluetoothAdapter])
"adapter: {0:X12} LE={1} classic={2}" -f $ad.BluetoothAddress, $ad.IsLowEnergySupported, $ad.IsClassicSupported

[void][Windows.Devices.Enumeration.DeviceInformation, Windows.Devices.Enumeration, ContentType=WindowsRuntime]
$sel = [Windows.Devices.Bluetooth.BluetoothLEDevice]::GetDeviceSelectorFromPairingState($false)
$found = Await ([Windows.Devices.Enumeration.DeviceInformation]::FindAllAsync($sel)) ([Windows.Devices.Enumeration.DeviceInformationCollection])
"scan: " + (($found | ForEach-Object { "'" + $_.Name + "' " + ($_.Id -replace '.*-','') }) -join '; ')

$addr = [Convert]::ToUInt64($target.Replace(':',''), 16)
$dev = Await ([Windows.Devices.Bluetooth.BluetoothLEDevice]::FromBluetoothAddressAsync($addr)) ([Windows.Devices.Bluetooth.BluetoothLEDevice])
if (-not $dev) { throw "device not found" }
$svcs = Await ($dev.GetGattServicesAsync([Windows.Devices.Bluetooth.BluetoothCacheMode]::Uncached)) ([Windows.Devices.Bluetooth.GenericAttributeProfile.GattDeviceServicesResult])
[void][Windows.Devices.Enumeration.DevicePairingResult, Windows.Devices.Enumeration, ContentType=WindowsRuntime]
$pi = $dev.DeviceInformation.Pairing
if (-not $NoPair -and -not $pi.IsPaired) {
  $pr = Await ($pi.PairAsync([Windows.Devices.Enumeration.DevicePairingProtectionLevel]::Default)) ([Windows.Devices.Enumeration.DevicePairingResult])
  "pair: status=$($pr.Status) protection=$($pr.ProtectionLevelUsed)"
} else { "pair: already paired=$($pi.IsPaired)" }
"connected: name='$($dev.Name)' status=$($dev.ConnectionStatus) gatt=$($svcs.Status) services=$($svcs.Services.Count)"
$reads = 0
foreach ($s in $svcs.Services) {
  $cr = Await ($s.GetCharacteristicsAsync([Windows.Devices.Bluetooth.BluetoothCacheMode]::Uncached)) ([Windows.Devices.Bluetooth.GenericAttributeProfile.GattCharacteristicsResult])
  foreach ($c in $cr.Characteristics) {
    if (-not ($c.CharacteristicProperties -band [Windows.Devices.Bluetooth.GenericAttributeProfile.GattCharacteristicProperties]::Read)) { continue }
    $rv = Await ($c.ReadValueAsync([Windows.Devices.Bluetooth.BluetoothCacheMode]::Uncached)) ([Windows.Devices.Bluetooth.GenericAttributeProfile.GattReadResult])
    "  {0} {1} -> {2}" -f $s.Uuid.ToString().Substring(4,4), $c.Uuid.ToString().Substring(0,8), $rv.Status
    if ($rv.Status -eq 'Success') { $reads++ }
  }
}
$dev.Dispose()
if ($svcs.Status -eq 'Success' -and $reads -gt 0) { "RESULT OK ($reads reads)" } else { "RESULT FAIL" }
