<#
.SYNOPSIS
    Draw the app's SVG icon in the sizes Windows uses and write them into one .ico file.
.DESCRIPTION
    Knows just what our icon is made of: a rounded rectangle and one path in a moved and scaled
    group. Anything else in the file is an error, so that a new drawing cannot go wrong unnoticed.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Svg,
    [Parameter(Mandatory)][string]$Output
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
Add-Type -AssemblyName PresentationCore, WindowsBase

$number = { param($text) [double]::Parse($text, [Globalization.CultureInfo]::InvariantCulture) }
$root = ([xml](Get-Content $Svg -Raw)).DocumentElement
$elements = @($root.SelectNodes('//*') | ForEach-Object LocalName) -join ' '
if ($elements -ne 'svg rect g path' -or $root.viewBox -ne '0 0 128 128' -or $root.g.path.'fill-rule' -ne 'evenodd') { throw "$Svg is drawn in a way this script does not know" }
if ($root.g.transform -notmatch '^translate\((\S+) (\S+)\) scale\((\S+)\)$') { throw "unknown transform: $($root.g.transform)" }
$x, $y, $scale = $Matches[1..3] | ForEach-Object { & $number $_ }

$brush = { param($color) New-Object Windows.Media.SolidColorBrush ([Windows.Media.ColorConverter]::ConvertFromString($color)) }
$rect = $root.rect
$back = New-Object Windows.Rect (& $number $rect.x), (& $number $rect.y), (& $number $rect.width), (& $number $rect.height)
$radius = & $number $rect.rx
$drawing = [Windows.Media.Geometry]::Parse("F0 $($root.g.path.d)") # F0: even-odd

$images = foreach ($size in 16, 20, 24, 32, 40, 48, 64, 256) {
    $visual = New-Object Windows.Media.DrawingVisual
    $context = $visual.RenderOpen()
    # The margin around the rectangle is for Linux; on Windows icons fill their square.
    $zoom = $size / $back.Width
    $context.PushTransform((New-Object Windows.Media.ScaleTransform $zoom, $zoom))
    $context.PushTransform((New-Object Windows.Media.TranslateTransform (-$back.X), (-$back.Y)))
    $context.DrawRoundedRectangle((& $brush $rect.fill), $null, $back, $radius, $radius)
    $context.PushTransform((New-Object Windows.Media.TranslateTransform $x, $y))
    $context.PushTransform((New-Object Windows.Media.ScaleTransform $scale, $scale))
    $context.DrawGeometry((& $brush $root.g.path.fill), $null, $drawing)
    $context.Close()
    $bitmap = New-Object Windows.Media.Imaging.RenderTargetBitmap $size, $size, 96, 96, ([Windows.Media.PixelFormats]::Pbgra32)
    $bitmap.Render($visual)
    $encoder = New-Object Windows.Media.Imaging.PngBitmapEncoder
    $encoder.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
    $png = New-Object IO.MemoryStream
    $encoder.Save($png)
    @{ Size = $size; Png = $png.ToArray() }
}

$file = New-Object IO.MemoryStream
$writer = New-Object IO.BinaryWriter $file
$writer.Write([uint16]0); $writer.Write([uint16]1); $writer.Write([uint16]$images.Count)
$offset = 6 + 16 * $images.Count
foreach ($image in $images) {
    $edge = [byte]($image.Size % 256) # 0 stands for 256
    $writer.Write([byte[]]($edge, $edge, 0, 0))
    $writer.Write([uint16]1); $writer.Write([uint16]32)
    $writer.Write([uint32]$image.Png.Length); $writer.Write([uint32]$offset)
    $offset += $image.Png.Length
}
foreach ($image in $images) { $writer.Write([byte[]]$image.Png) }
[IO.File]::WriteAllBytes($Output, $file.ToArray())
