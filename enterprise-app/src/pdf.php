<?php
// Minimal PDF 1.4 invoice generator with no external libraries.
// Produces a single A4 page using the built-in Helvetica font.
declare(strict_types=1);

function pdf_escape(string $s): string
{
    // Keep printable ASCII only and escape PDF string delimiters.
    $s = preg_replace('/[^\x20-\x7E]/', '?', $s);
    return str_replace(['\\', '(', ')'], ['\\\\', '\\(', '\\)'], $s);
}

/**
 * @param array $lines list of [x, y, fontSize, bold(bool), text]
 */
function pdf_build(array $lines, string $title): string
{
    $content = '';
    foreach ($lines as [$x, $y, $size, $bold, $text]) {
        $font = $bold ? 'F2' : 'F1';
        $content .= sprintf("BT /%s %d Tf %d %d Td (%s) Tj ET\n", $font, $size, $x, $y, pdf_escape($text));
    }
    // Separator lines under the header and above the total
    $content .= "0.5 w 50 735 m 545 735 l S\n50 520 m 545 520 l S\n";

    $objects = [
        '<< /Type /Catalog /Pages 2 0 R >>',
        '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>',
        '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
        '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>',
        '<< /Length ' . strlen($content) . " >>\nstream\n" . $content . "endstream",
        '<< /Title (' . pdf_escape($title) . ') /Producer (Enterprise Application Prototype) >>',
    ];

    $pdf = "%PDF-1.4\n%\xE2\xE3\xCF\xD3\n";
    $offsets = [];
    foreach ($objects as $i => $obj) {
        $offsets[] = strlen($pdf);
        $pdf .= ($i + 1) . " 0 obj\n" . $obj . "\nendobj\n";
    }
    $xref = strlen($pdf);
    $pdf .= "xref\n0 " . (count($objects) + 1) . "\n0000000000 65535 f \n";
    foreach ($offsets as $off) {
        $pdf .= sprintf("%010d 00000 n \n", $off);
    }
    $pdf .= "trailer\n<< /Size " . (count($objects) + 1) . " /Root 1 0 R /Info 7 0 R >>\nstartxref\n$xref\n%%EOF\n";
    return $pdf;
}

/** Builds the invoice PDF for one invoice row. */
function invoice_pdf(array $inv, string $terminalId, string $username): string
{
    $amount = number_format((float) $inv['amount'], 2);
    $lines = [
        [50, 780, 20, true,  'INVOICE'],
        [50, 755, 10, false, 'Enterprise Application Prototype - synthetic data for testing only'],
        [50, 705, 11, true,  'Invoice number:'],   [180, 705, 11, false, $inv['invoice_no']],
        [50, 685, 11, true,  'Issue date:'],       [180, 685, 11, false, $inv['issued_on']],
        [50, 665, 11, true,  'Customer:'],         [180, 665, 11, false, $inv['customer_name']],
        [50, 625, 11, true,  'Description'],       [430, 625, 11, true,  'Amount'],
        [50, 600, 11, false, $inv['description']], [430, 600, 11, false, $inv['currency'] . ' ' . $amount],
        [50, 495, 12, true,  'Total due'],         [430, 495, 12, true,  $inv['currency'] . ' ' . $amount],
        [50, 120, 8,  false, 'Printed at terminal ' . $terminalId . ' by ' . $username . ' on ' . gmdate('Y-m-d H:i:s') . ' UTC'],
        [50, 105, 8,  false, 'Sent directly to an approved printer through the Local Integration Gateway.'],
    ];
    return pdf_build($lines, 'Invoice ' . $inv['invoice_no']);
}
