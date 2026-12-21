# Pair a Bluetooth device from Windows and use it: by default an LE device
# (vbt-sim-bumble --profile keyboard), then read one typed line from this
# console; with -classic a Classic one (--profile speaker), then -play N
# plays an N-second tone to it (Windows' A2DP source).
#
# Run it in a logged-in user's session, not as SYSTEM: Windows only pairs for
# an interactive user. From the host, as SYSTEM via the guest agent:
#   schtasks /Create /TN btpair /TR "powershell -NoProfile -ExecutionPolicy Bypass
#     -File C:\bt\win-pair.ps1 -name 'BT Keyboard'" /SC ONCE /ST 23:59 /RU <user> /IT /F
#   schtasks /Run /TN btpair        (output: C:\bt\pair.log)
# Basic DeviceInformation.Pairing.PairAsync fails at once outside a packaged
# app, so this uses custom pairing with a handler that accepts, compiled with
# csc (PowerShell 5.1 can't attach WinRT event handlers itself).
param([string]$name = "BT Keyboard", [string]$log = "C:\bt\pair.log",
      [switch]$classic, [int]$play = 0, [switch]$noread,
      [switch]$repair, [switch]$playonly)
# -repair: forget an existing pairing with $name first.
# -playonly: no pairing, just play to the (already paired) device.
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
[void][Windows.Devices.Bluetooth.BluetoothDevice, Windows.Devices.Bluetooth, ContentType=WindowsRuntime]
[void][Windows.Devices.Enumeration.DeviceUnpairingResult, Windows.Devices.Enumeration, ContentType=WindowsRuntime]
if ($repair) {
  $psel = if ($classic) { [Windows.Devices.Bluetooth.BluetoothDevice]::GetDeviceSelectorFromPairingState($true) }
          else { [Windows.Devices.Bluetooth.BluetoothLEDevice]::GetDeviceSelectorFromPairingState($true) }
  $paired = Await ([Windows.Devices.Enumeration.DeviceInformation]::FindAllAsync($psel)) ([Windows.Devices.Enumeration.DeviceInformationCollection])
  foreach ($d in ($paired | ? { $_.Name -eq $name })) {
    $u = Await ($d.Pairing.UnpairAsync()) ([Windows.Devices.Enumeration.DeviceUnpairingResult])
    "unpair '$($d.Name)': $($u.Status)"
  }
  Start-Sleep 5
}
if (-not $playonly) {
  $sel = if ($classic) { [Windows.Devices.Bluetooth.BluetoothDevice]::GetDeviceSelectorFromPairingState($false) }
         else { [Windows.Devices.Bluetooth.BluetoothLEDevice]::GetDeviceSelectorFromPairingState($false) }
  $aep = $null
  for ($i = 0; $i -lt 6 -and -not $aep; $i++) {   # Classic results come in as the inquiry runs
    $found = Await ([Windows.Devices.Enumeration.DeviceInformation]::FindAllAsync($sel)) ([Windows.Devices.Enumeration.DeviceInformationCollection])
    "scan: " + (($found | % { "'" + $_.Name + "'" }) -join "; ")
    $aep = $found | ? { $_.Name -eq $name } | select -First 1
    if (-not $aep) { Start-Sleep 5 }
  }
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
}
Get-PnpDevice -PresentOnly | ? { $_.FriendlyName -like "*$name*" -or $_.Class -in "Keyboard","Mouse","AudioEndpoint" } |
  ft Status,Class,FriendlyName -auto | Out-String -Width 200
if ($play -gt 0) {
  # A 440 Hz tone, 16-bit stereo 44.1 kHz, to the default output device:
  # the paired speaker, when it is the only one.
  $rate = 44100; $n = $rate * $play
  $ms = New-Object IO.MemoryStream; $w = New-Object IO.BinaryWriter($ms)
  $w.Write([Text.Encoding]::ASCII.GetBytes("RIFF")); $w.Write([int](36 + $n * 4))
  $w.Write([Text.Encoding]::ASCII.GetBytes("WAVEfmt ")); $w.Write([int]16); $w.Write([int16]1)
  $w.Write([int16]2); $w.Write([int]$rate); $w.Write([int]($rate * 4)); $w.Write([int16]4); $w.Write([int16]16)
  $w.Write([Text.Encoding]::ASCII.GetBytes("data")); $w.Write([int]($n * 4))
  for ($k = 0; $k -lt $n; $k++) { $v = [int16](8000 * [Math]::Sin(2 * [Math]::PI * 440 * $k / $rate)); $w.Write($v); $w.Write($v) }
  $ms.Position = 0
  $t0 = Get-Date
  (New-Object Media.SoundPlayer($ms)).PlaySync()
  "played $play s tone in $([int]((Get-Date) - $t0).TotalSeconds) s"
}
if (-not $noread) {
  "waiting for typed text..."
  $typed = Read-Host "type"
  "TYPED: [$typed]"
}
Stop-Transcript | Out-Null
