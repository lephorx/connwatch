# Renders the ConnWatch shield logo to assets\icon.ico (multi-size) and assets\logo.png.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$root = Split-Path -Parent $PSScriptRoot
$assets = Join-Path $root 'assets'
New-Item -ItemType Directory -Force $assets | Out-Null

function New-Logo([int]$s) {
    $bmp = New-Object System.Drawing.Bitmap $s, $s
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'; $g.PixelOffsetMode = 'HighQuality'
    $g.Clear([System.Drawing.Color]::Transparent)

    # rounded square with gradient
    $r = [single]($s * 0.24); $pad = [single]($s * 0.04); $w = [single]($s - 2 * $pad)
    $rect = New-Object System.Drawing.RectangleF $pad, $pad, $w, $w
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = 2 * $r
    $path.AddArc($rect.X, $rect.Y, $d, $d, 180, 90)
    $path.AddArc($rect.Right - $d, $rect.Y, $d, $d, 270, 90)
    $path.AddArc($rect.Right - $d, $rect.Bottom - $d, $d, $d, 0, 90)
    $path.AddArc($rect.X, $rect.Bottom - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    $c1 = [System.Drawing.Color]::FromArgb(255, 0x7C, 0x8C, 0xFF)
    $c2 = [System.Drawing.Color]::FromArgb(255, 0x3D, 0xD6, 0xC6)
    $br = New-Object System.Drawing.Drawing2D.LinearGradientBrush $rect, $c1, $c2, 45
    $g.FillPath($br, $path)

    # shield
    function P([double]$x, [double]$y) { New-Object System.Drawing.PointF ([single]($x * $s)), ([single]($y * $s)) }
    $sh = New-Object System.Drawing.Drawing2D.GraphicsPath
    $sh.AddLine((P 0.5 0.19), (P 0.77 0.29))
    $sh.AddLine((P 0.77 0.29), (P 0.77 0.48))
    $sh.AddBezier((P 0.77 0.48), (P 0.77 0.66), (P 0.65 0.76), (P 0.5 0.83))
    $sh.AddBezier((P 0.5 0.83), (P 0.35 0.76), (P 0.23 0.66), (P 0.23 0.48))
    $sh.AddLine((P 0.23 0.48), (P 0.23 0.29))
    $sh.CloseFigure()
    $g.FillPath([System.Drawing.Brushes]::White, $sh)

    # pulse line
    if ($s -ge 24) {
        $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(255, 0x1E, 0x2B, 0x55)), ([single][Math]::Max(1.5, $s * 0.05))
        $pen.StartCap = 'Round'; $pen.EndCap = 'Round'; $pen.LineJoin = 'Round'
        $pts = [System.Drawing.PointF[]]@((P 0.32 0.51), (P 0.42 0.51), (P 0.465 0.40), (P 0.53 0.63), (P 0.575 0.51), (P 0.68 0.51))
        $g.DrawLines($pen, $pts)
    }
    $g.Dispose()
    return $bmp
}

$sizes = 16, 20, 24, 32, 40, 48, 64, 128, 256
$pngs = foreach ($sz in $sizes) {
    $b = New-Logo $sz; $ms = New-Object System.IO.MemoryStream
    $b.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png); $b.Dispose()
    , $ms.ToArray()
}
$ico = New-Object System.IO.MemoryStream
$bw = New-Object System.IO.BinaryWriter $ico
$bw.Write([uint16]0); $bw.Write([uint16]1); $bw.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $sz = $sizes[$i]; $len = $pngs[$i].Length
    $bw.Write([byte]($(if ($sz -ge 256) { 0 } else { $sz }))); $bw.Write([byte]($(if ($sz -ge 256) { 0 } else { $sz })))
    $bw.Write([byte]0); $bw.Write([byte]0); $bw.Write([uint16]1); $bw.Write([uint16]32)
    $bw.Write([uint32]$len); $bw.Write([uint32]$offset); $offset += $len
}
foreach ($p in $pngs) { $bw.Write($p) }
[System.IO.File]::WriteAllBytes((Join-Path $assets 'icon.ico'), $ico.ToArray())
$big = New-Logo 512; $big.Save((Join-Path $assets 'logo.png'), [System.Drawing.Imaging.ImageFormat]::Png); $big.Dispose()
Write-Host "Wrote assets\icon.ico and assets\logo.png"
