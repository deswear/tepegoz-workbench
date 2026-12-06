param(
  [Parameter(Mandatory = $true)][string]$FilePath,
  [int]$MaxPages = 6
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

try {
  Add-Type -AssemblyName System.Runtime.WindowsRuntime

  $null = [Windows.Storage.StorageFile, Windows.Storage, ContentType = WindowsRuntime]
  $null = [Windows.Storage.FileAccessMode, Windows.Storage, ContentType = WindowsRuntime]
  $null = [Windows.Storage.Streams.InMemoryRandomAccessStream, Windows.Storage.Streams, ContentType = WindowsRuntime]
  $null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType = WindowsRuntime]
  $null = [Windows.Graphics.Imaging.SoftwareBitmap, Windows.Graphics.Imaging, ContentType = WindowsRuntime]
  $null = [Windows.Media.Ocr.OcrEngine, Windows.Media.Ocr, ContentType = WindowsRuntime]
  $null = [Windows.Media.Ocr.OcrResult, Windows.Media.Ocr, ContentType = WindowsRuntime]
  $null = [Windows.Data.Pdf.PdfDocument, Windows.Data.Pdf, ContentType = WindowsRuntime]
  $null = [Windows.Data.Pdf.PdfPageRenderOptions, Windows.Data.Pdf, ContentType = WindowsRuntime]
  $null = [Windows.Globalization.Language, Windows.Globalization, ContentType = WindowsRuntime]

  $asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq "AsTask" -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
  })[0]
  $asTaskAction = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq "AsTask" -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq "IAsyncAction"
  })[0]

  function Await-WinRTResult($op, $resultType) {
    $netTask = $asTaskGeneric.MakeGenericMethod($resultType).Invoke($null, @($op))
    $netTask.Wait(-1) | Out-Null
    return $netTask.Result
  }

  function Await-WinRTAction($act) {
    $netTask = $asTaskAction.Invoke($null, @($act))
    $netTask.Wait(-1) | Out-Null
  }

  function Get-OcrTextFromStream($stream, $engine) {
    $decoder = Await-WinRTResult ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
    $bitmap = Await-WinRTResult ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
    try {
      $ocrRes = Await-WinRTResult ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
      return [string]$ocrRes.Text
    } finally {
      if ($null -ne $bitmap) { $bitmap.Dispose() }
    }
  }

  $MaxPages = [Math]::Min(8, [Math]::Max(1, $MaxPages))
  $fullPath = [System.IO.Path]::GetFullPath($FilePath)
  $tempRoot = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath())
  if (-not $tempRoot.EndsWith([System.IO.Path]::DirectorySeparatorChar)) {
    $tempRoot = $tempRoot + [System.IO.Path]::DirectorySeparatorChar
  }
  $leafName = [System.IO.Path]::GetFileName($fullPath)
  $ext = [System.IO.Path]::GetExtension($fullPath).ToLowerInvariant()
  $allowedExts = @(".pdf", ".png", ".jpg", ".jpeg", ".bmp", ".webp", ".tif", ".tiff")
  if (
    (-not $fullPath.StartsWith($tempRoot, [System.StringComparison]::OrdinalIgnoreCase)) -or
    (-not $leafName.StartsWith("tepegoz-ocr-", [System.StringComparison]::OrdinalIgnoreCase)) -or
    ($allowedExts -notcontains $ext)
  ) {
    throw "Gecersiz OCR gecici dosya yolu."
  }
  if (-not (Test-Path -LiteralPath $fullPath)) {
    throw "Dosya bulunamadi: $fullPath"
  }

  $trLang = [Windows.Globalization.Language]::new("tr")
  $engine = if ([Windows.Media.Ocr.OcrEngine]::IsLanguageSupported($trLang)) {
    [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($trLang)
  } else {
    [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
  }
  if ($null -eq $engine) {
    throw "Windows OCR dili kullanilamiyor."
  }

  $storageFile = Await-WinRTResult ([Windows.Storage.StorageFile]::GetFileFromPathAsync($fullPath)) ([Windows.Storage.StorageFile])
  $pagesOut = New-Object System.Collections.Generic.List[string]

  if ($ext -eq ".pdf") {
    $pdfDoc = Await-WinRTResult ([Windows.Data.Pdf.PdfDocument]::LoadFromFileAsync($storageFile)) ([Windows.Data.Pdf.PdfDocument])
    $limit = [Math]::Min([int]$pdfDoc.PageCount, $MaxPages)
    for ($idx = 0; $idx -lt $limit; $idx++) {
      $page = $pdfDoc.GetPage([uint32]$idx)
      $memStream = [Windows.Storage.Streams.InMemoryRandomAccessStream]::new()
      try {
        $opts = [Windows.Data.Pdf.PdfPageRenderOptions]::new()
        $opts.DestinationWidth = [uint32]1800
        Await-WinRTAction ($page.RenderToStreamAsync($memStream, $opts))
        $memStream.Seek(0) | Out-Null
        $txt = Get-OcrTextFromStream $memStream $engine
        if ($txt) { $pagesOut.Add($txt) }
      } finally {
        if ($null -ne $memStream) { $memStream.Dispose() }
        if ($null -ne $page) { $page.Dispose() }
      }
    }
  } else {
    $fStream = Await-WinRTResult ($storageFile.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
    try {
      $txt = Get-OcrTextFromStream $fStream $engine
      if ($txt) { $pagesOut.Add($txt) }
    } finally {
      $fStream.Dispose()
    }
  }

  $outObj = @{
    ok = $true
    text = ($pagesOut -join "`n")
    pages = $pagesOut.Count
    language = [string]$engine.RecognizerLanguage.LanguageTag
  }
  Write-Output ($outObj | ConvertTo-Json -Compress)
} catch {
  $errObj = @{
    ok = $false
    error = [string]$_.Exception.Message
  }
  Write-Output ($errObj | ConvertTo-Json -Compress)
}
