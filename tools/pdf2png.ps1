# Rasterises PDF pages to PNG using the built-in Windows.Data.Pdf engine.
param([string]$Pdf = "C:\SYSTEME\MYLO\pitch.pdf", [int[]]$Pages = @(0), [string]$OutDir = "C:\Users\Toru\AppData\Local\Temp\opencode\pdfpng")

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() |
  Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and
                 $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]

function Await($op, $type) {
  $m = $asTaskGeneric.MakeGenericMethod($type)
  $t = $m.Invoke($null, @($op))
  $t.Wait(-1) | Out-Null
  $t.Result
}
function AwaitAction($op) {
  $m = ([System.WindowsRuntimeSystemExtensions].GetMethods() |
        Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and
                       $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' })[0]
  $t = $m.Invoke($null, @($op)); $t.Wait(-1) | Out-Null
}

[Windows.Storage.StorageFile,      Windows.Storage, ContentType=WindowsRuntime] | Out-Null
[Windows.Data.Pdf.PdfDocument,    Windows.Data.Pdf, ContentType=WindowsRuntime] | Out-Null
[Windows.Storage.Streams.InMemoryRandomAccessStream, Windows.Storage.Streams, ContentType=WindowsRuntime] | Out-Null

$file = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync($Pdf)) ([Windows.Storage.StorageFile])
$doc  = Await ([Windows.Data.Pdf.PdfDocument]::LoadFromFileAsync($file)) ([Windows.Data.Pdf.PdfDocument])
Write-Output "PDF page count: $($doc.PageCount)"

foreach ($p in $Pages) {
  if ($p -ge $doc.PageCount) { Write-Output "skip page $p (out of range)"; continue }
  $page = $doc.GetPage([uint32]$p)

  $stream = New-Object Windows.Storage.Streams.InMemoryRandomAccessStream
  $opts = New-Object Windows.Data.Pdf.PdfPageRenderOptions
  $opts.DestinationWidth = [uint32]1920

  AwaitAction ($page.RenderToStreamAsync($stream, $opts))

  $reader = New-Object Windows.Storage.Streams.DataReader($stream.GetInputStreamAt(0))
  Await ($reader.LoadAsync([uint32]$stream.Size)) ([uint32]) | Out-Null
  $bytes = New-Object byte[] $stream.Size
  $reader.ReadBytes($bytes)
  $reader.Dispose(); $stream.Dispose(); $page.Close()

  $out = Join-Path $OutDir ("page{0:d2}.png" -f ($p + 1))
  [System.IO.File]::WriteAllBytes($out, $bytes)
  Write-Output ("page {0} -> {1} ({2} KB)" -f ($p + 1), $out, [math]::Round($bytes.Length / 1KB))
}