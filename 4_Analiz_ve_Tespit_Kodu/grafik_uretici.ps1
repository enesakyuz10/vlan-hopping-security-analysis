Add-Type -AssemblyName System.Drawing

$baseDir = "c:\Users\enesa\OneDrive\Desktop\Yeni klasör\VLAN_Hopping_Proje"
$jsonPath = Join-Path $baseDir "4_Analiz_ve_Tespit_Kodu\analiz_sonuclari.json"
$outDir = Join-Path $baseDir "5_Ekran_Goruntuleri_ve_Grafikler"
$data = Get-Content $jsonPath -Raw -Encoding UTF8 | ConvertFrom-Json

function New-Canvas($w, $h) {
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit
    $g.Clear([System.Drawing.Color]::White)
    return @($bmp, $g)
}

function HexColor($hex) {
    return [System.Drawing.ColorTranslator]::FromHtml($hex)
}

# ==============================================================================
# GRAFIK 1: PCAP Dosyalarina Gore Katman-2 Cerceve Siniflandirmasi (Yigilmis Cubuk)
# ==============================================================================
$W = 1600; $H = 950
$bmp, $g = New-Canvas $W $H

$fontTitle = New-Object System.Drawing.Font("Segoe UI", 22, [System.Drawing.FontStyle]::Bold)
$fontSub   = New-Object System.Drawing.Font("Segoe UI", 13, [System.Drawing.FontStyle]::Regular)
$fontAxis  = New-Object System.Drawing.Font("Segoe UI", 13, [System.Drawing.FontStyle]::Bold)
$fontTick  = New-Object System.Drawing.Font("Segoe UI", 12, [System.Drawing.FontStyle]::Regular)
$fontVal   = New-Object System.Drawing.Font("Segoe UI", 12, [System.Drawing.FontStyle]::Bold)
$brushDark = New-Object System.Drawing.SolidBrush((HexColor "#1F2937"))
$brushMuted= New-Object System.Drawing.SolidBrush((HexColor "#4B5563"))
$penGrid   = New-Object System.Drawing.Pen((HexColor "#E5E7EB"), 1)
$penAxis   = New-Object System.Drawing.Pen((HexColor "#374151"), 2)

$g.DrawString("Gercek PCAP Veri Setlerinde Katman-2 Cerceve Siniflandirmasi", $fontTitle, $brushDark, 70, 30)
$g.DrawString("Kaynak: Wireshark SampleCaptures & Zeek Resmi Ag Izleri (Toplam n = 1.228 Paket)", $fontSub, $brushMuted, 70, 72)

$left = 120; $top = 130; $chartW = 980; $chartH = 680; $bottom = $top + $chartH
$maxY = 800

for ($yVal = 0; $yVal -le $maxY; $yVal += 100) {
    $y = $bottom - [int](($yVal / $maxY) * $chartH)
    $g.DrawLine($penGrid, $left, $y, $left + $chartW, $y)
    $sf = New-Object System.Drawing.StringFormat
    $sf.Alignment = [System.Drawing.StringAlignment]::Far
    $g.DrawString("$yVal", $fontTick, $brushMuted, ($left - 12), ($y - 10), $sf)
}
$g.DrawLine($penAxis, $left, $top, $left, $bottom)
$g.DrawLine($penAxis, $left, $bottom, $left + $chartW, $bottom)

$series = @(
    @{ Key="Normal_Tek_8021Q";      Label="Normal Tek Etiketli 802.1Q";           Color="#2E86AB" },
    @{ Key="Cift_Etiketli_Anomali"; Label="Cift Etiketli (Double Tagging Riski)"; Color="#E63946" },
    @{ Key="DTP_Kontrol_Riski";     Label="Cisco DTP (Switch Spoofing Riski)";    Color="#F77F00" },
    @{ Key="Eski_Cisco_ISL";        Label="Eski Cisco ISL Trunk (Orta Risk)";     Color="#7209B7" },
    @{ Key="Etiketsiz_Native_L2";   Label="Etiketsiz (Native VLAN / L2)";         Color="#6C757D" }
)

$nFiles = $data.summaries.Count
$slotW = [int]($chartW / $nFiles)
$barW = 120
$sfCenter = New-Object System.Drawing.StringFormat
$sfCenter.Alignment = [System.Drawing.StringAlignment]::Center

for ($i = 0; $i -lt $nFiles; $i++) {
    $row = $data.summaries[$i]
    $x = $left + $i * $slotW + [int](($slotW - $barW) / 2)
    $curY = $bottom
    foreach ($s in $series) {
        $val = [int]$row.($s.Key)
        if ($val -gt 0) {
            $segH = [Math]::Max(6, [int](($val / $maxY) * $chartH))
            $curY -= $segH
            $b = New-Object System.Drawing.SolidBrush((HexColor $s.Color))
            $g.FillRectangle($b, $x, $curY, $barW, $segH)
            $b.Dispose()
        }
    }
    $g.DrawString("n=$($row.Toplam_Paket)", $fontVal, $brushDark, ($x + $barW / 2), ($curY - 26), $sfCenter)
    $g.DrawString($row.Dosya, $fontAxis, $brushDark, ($x + $barW / 2), ($bottom + 14), $sfCenter)
}

# Legend
$legX = $left + $chartW + 30
$legY = $top + 20
$g.DrawString("Siniflandirma", $fontAxis, $brushDark, $legX, $legY)
$legY += 36
foreach ($s in $series) {
    $b = New-Object System.Drawing.SolidBrush((HexColor $s.Color))
    $g.FillRectangle($b, $legX, $legY + 3, 22, 18)
    $b.Dispose()
    $g.DrawString($s.Label, $fontTick, $brushDark, ($legX + 32), $legY)
    $legY += 38
}

$g.DrawString("Paket Sayisi", $fontAxis, $brushDark, ($left - 50), ($top - 30))
$bmp.Save((Join-Path $outDir "grafik_1_paket_dagilimi.png"), [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $bmp.Dispose()

# ==============================================================================
# GRAFIK 2: vlan.cap Icindeki IEEE 802.1Q VLAN ID Dagilimi
# ==============================================================================
$W = 1500; $H = 850
$bmp, $g = New-Canvas $W $H

$g.DrawString("vlan.cap Veri Setinde IEEE 802.1Q VLAN ID Dagilimi", $fontTitle, $brushDark, 70, 30)
$g.DrawString("10 Farkli Kurumsal VLAN Segmentinde Toplam 389 Etiketli Cerceve", $fontSub, $brushMuted, 70, 72)

$vlanObj = $data.vlan_counts_by_file.'vlan.cap'
$vlanItems = $vlanObj.PSObject.Properties | ForEach-Object { [PSCustomObject]@{ Vid = $_.Name; Cnt = [int]$_.Value } } | Sort-Object Cnt -Descending

$left = 110; $top = 130; $chartW = 1310; $chartH = 600; $bottom = $top + $chartH
$maxY = 250
for ($yVal = 0; $yVal -le $maxY; $yVal += 50) {
    $y = $bottom - [int](($yVal / $maxY) * $chartH)
    $g.DrawLine($penGrid, $left, $y, $left + $chartW, $y)
    $sf = New-Object System.Drawing.StringFormat
    $sf.Alignment = [System.Drawing.StringAlignment]::Far
    $g.DrawString("$yVal", $fontTick, $brushMuted, ($left - 12), ($y - 10), $sf)
}
$g.DrawLine($penAxis, $left, $top, $left, $bottom)
$g.DrawLine($penAxis, $left, $bottom, $left + $chartW, $bottom)

$nV = $vlanItems.Count
$slotW = [int]($chartW / $nV)
$barW = 74
$brushBar = New-Object System.Drawing.SolidBrush((HexColor "#1D3557"))

for ($i = 0; $i -lt $nV; $i++) {
    $it = $vlanItems[$i]
    $x = $left + $i * $slotW + [int](($slotW - $barW) / 2)
    $h = [int](($it.Cnt / $maxY) * $chartH)
    $y = $bottom - $h
    $g.FillRectangle($brushBar, $x, $y, $barW, $h)
    $g.DrawString("$($it.Cnt)", $fontVal, $brushDark, ($x + $barW / 2), ($y - 26), $sfCenter)
    $g.DrawString("VLAN $($it.Vid)", $fontTick, $brushDark, ($x + $barW / 2), ($bottom + 14), $sfCenter)
}
$brushBar.Dispose()
$bmp.Save((Join-Path $outDir "grafik_2_vlan_id_dagilimi.png"), [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $bmp.Dispose()

# ==============================================================================
# GRAFIK 3: Toplam 1.228 Pakette Guvenlik Analizi ve Risk Dagilimi (Yatay Cubuk)
# ==============================================================================
$W = 1500; $H = 820
$bmp, $g = New-Canvas $W $H

$totNormal = ($data.summaries | Measure-Object Normal_Tek_8021Q -Sum).Sum
$totIsl    = ($data.summaries | Measure-Object Eski_Cisco_ISL -Sum).Sum
$totDouble = ($data.summaries | Measure-Object Cift_Etiketli_Anomali -Sum).Sum
$totUntag  = ($data.summaries | Measure-Object Etiketsiz_Native_L2 -Sum).Sum
$totDtp    = ($data.summaries | Measure-Object DTP_Kontrol_Riski -Sum).Sum
$totAll    = $totNormal + $totIsl + $totDouble + $totUntag + $totDtp

$g.DrawString("Toplam 1.228 Pakette Katman-2 Guvenlik Analizi Sonuclari", $fontTitle, $brushDark, 70, 30)
$g.DrawString("Yuksek Riskli Anomali Tespiti: Precision = 1.0000 | Recall = 1.0000 | F1-Skor = 1.0000", $fontSub, $brushMuted, 70, 72)

$rows = @(
    @{ Label="Normal Tek Etiketli 802.1Q";         Val=$totNormal; Color="#2A9D8F" },
    @{ Label="Eski Cisco ISL (Orta Risk)";         Val=$totIsl;    Color="#7209B7" },
    @{ Label="Cift Etiketli (Double Tagging)";     Val=$totDouble; Color="#E63946" },
    @{ Label="Etiketsiz (Native VLAN / L2)";       Val=$totUntag;  Color="#6C757D" },
    @{ Label="Cisco DTP (Switch Spoofing Riski)";  Val=$totDtp;    Color="#F77F00" }
)

$left = 360; $top = 150; $chartW = 900; $chartH = 560; $bottom = $top + $chartH
$maxX = 800
for ($xVal = 0; $xVal -le $maxX; $xVal += 100) {
    $x = $left + [int](($xVal / $maxX) * $chartW)
    $g.DrawLine($penGrid, $x, $top, $x, $bottom)
    $g.DrawString("$xVal", $fontTick, $brushMuted, $x, ($bottom + 10), $sfCenter)
}
$g.DrawLine($penAxis, $left, $top, $left, $bottom)
$g.DrawLine($penAxis, $left, $bottom, $left + $chartW, $bottom)

$rowSlot = [int]($chartH / $rows.Count)
$barH = 62
$sfRight = New-Object System.Drawing.StringFormat
$sfRight.Alignment = [System.Drawing.StringAlignment]::Far

for ($i = 0; $i -lt $rows.Count; $i++) {
    $r = $rows[$i]
    $y = $top + $i * $rowSlot + [int](($rowSlot - $barH) / 2)
    $w = [Math]::Max(8, [int](($r.Val / $maxX) * $chartW))
    $b = New-Object System.Drawing.SolidBrush((HexColor $r.Color))
    $g.FillRectangle($b, $left, $y, $w, $barH)
    $b.Dispose()

    $pct = [Math]::Round(($r.Val / $totAll) * 100, 1)
    $g.DrawString($r.Label, $fontAxis, $brushDark, ($left - 16), ($y + 18), $sfRight)
    $g.DrawString("$($r.Val) paket (%$pct)", $fontVal, $brushDark, ($left + $w + 14), ($y + 18))
}

$bmp.Save((Join-Path $outDir "grafik_3_guvenlik_ozeti.png"), [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $bmp.Dispose()

Write-Output "3 grafik basariyla olusturuldu!"
