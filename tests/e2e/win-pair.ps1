# Pair a BLE device (e.g. vbt-sim-bumble --profile keyboard) from Windows,
# list what Windows made of it, then read one typed line from this console.
#
# Run it in a logged-in user's session, not as SYSTEM: Windows only pairs for
# an interactive user. From the host, as SYSTEM via the guest agent:
#   schtasks /Create /TN btpair /TR "powershell -NoProfile -ExecutionPolicy Bypass
#     -File C:\bt\win-pair.ps1 -name 'BT Keyboard'" /SC ONCE /ST 23:59 /RU <user> /IT /F
#   schtasks /Run /TN btpair        (output: C:\bt\pair.log)
# Basic DeviceInformation.Pairing.PairAsync fails at once outside a packaged
# app, so this uses custom pairing with a handler that accepts, compiled with
# csc (PowerShell 5.1 can't attach WinRT event handlers itself).
param([string]$name = "BT Keyboard", [string]$log = "C:\bt\pair.log")
New-Item -ItemType Directory -Force C:\bt | Out-Null
Start-Transcript -Path $log -Force | Out-Null
$ErrorActionPreference = "Stop"
trap { "ERROR: $_"; Stop-Transcript | Out-Null; break }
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

[void][Windows.Devices.Enumeration.DeviceInformation, Windows.Devices.Enumeration, ContentType=WindowsRuntime]
[void][Windows.Devices.Enumeration.DevicePairingResult, Windows.Devices.Enumeration, ContentType=WindowsRuntime]
"session user: $env:USERNAME"
$sel = [Windows.Devices.Bluetooth.BluetoothLEDevice]::GetDeviceSelectorFromPairingState($false)
$found = Await ([Windows.Devices.Enumeration.DeviceInformation]::FindAllAsync($sel)) ([Windows.Devices.Enumeration.DeviceInformationCollection])
"scan: " + (($found | % { "'" + $_.Name + "'" }) -join "; ")
$aep = $found | ? { $_.Name -eq $name } | select -First 1
if (-not $aep) { throw "no unpaired device named $name" }
"aep id: $($aep.Id)  canpair=$($aep.Pairing.CanPair)"
# Basic PairAsync gives up at once outside a packaged app; custom pairing
# with a handler that accepts (Just Works / confirm) is what Settings does.
$cs = @"
using System; using System.Threading;
using Windows.Foundation; using Windows.Devices.Enumeration;
public static class BtPair {
  public static string Pair(string id) {
    var op1 = DeviceInformation.CreateFromIdAsync(id);
    while (op1.Status == AsyncStatus.Started) Thread.Sleep(50);
    var di = op1.GetResults();
    if (di.Pairing.IsPaired) return "AlreadyPaired";
    var c = di.Pairing.Custom;
    string kinds = "";
    c.PairingRequested += (s, a) => { kinds += a.PairingKind + " "; a.Accept(); };
    var op = c.PairAsync(DevicePairingKinds.ConfirmOnly | DevicePairingKinds.ConfirmPinMatch | DevicePairingKinds.DisplayPin,
                         DevicePairingProtectionLevel.None);
    var t0 = DateTime.Now;
    while (op.Status == AsyncStatus.Started && (DateTime.Now - t0).TotalSeconds < 60) Thread.Sleep(100);
    if (op.Status != AsyncStatus.Completed) return "op " + op.Status;
    var r = op.GetResults();
    return r.Status + " prot=" + r.ProtectionLevelUsed + " asked=[" + kinds + "]";
  }
}
"@
$fw = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319"
Set-Content C:\bt\BtPair.cs $cs
$refs = @("C:\Windows\System32\WinMetadata\Windows.Devices.winmd", "C:\Windows\System32\WinMetadata\Windows.Foundation.winmd",
          "$fw\System.Runtime.dll", "$fw\System.Runtime.InteropServices.WindowsRuntime.dll") | ? { Test-Path $_ } | % { "/r:$_" }
& "$fw\csc.exe" /nologo /t:library /out:C:\bt\BtPair.dll @refs C:\bt\BtPair.cs 2>&1 | Out-String
[void][Reflection.Assembly]::LoadFrom("C:\bt\BtPair.dll")
"custom pair: " + [BtPair]::Pair($aep.Id)
Start-Sleep 15
Get-PnpDevice -PresentOnly | ? { $_.FriendlyName -eq $name -or $_.Class -in "Keyboard","Mouse" } | ft Status,Class,FriendlyName -auto | Out-String -Width 200
"waiting for typed text..."
$typed = Read-Host "type"
"TYPED: [$typed]"
Stop-Transcript | Out-Null
