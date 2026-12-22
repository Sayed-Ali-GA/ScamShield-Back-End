
package com.scamshield.scanner;

import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;
import java.net.URI;

import javax.imageio.ImageIO;

import com.google.zxing.BinaryBitmap;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.ReaderException;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import com.scamshield.model.RiskAssessment;
import com.scamshield.model.ScanFinding;
import com.scamshield.service.ScanResult;

public class QRScanner {

    private String url;
    private String errorMessage;

    // Reads a QR code from an image.
    public String scanQR(String imagePath) {

        url = null;
        errorMessage = null;

        if (imagePath == null || imagePath.isBlank()) {
            errorMessage = "Please provide an image path.";
            return null;
        }

        try {
            BufferedImage image = ImageIO.read(new File(imagePath));

            if (image == null) {
                errorMessage = "Please use a valid image file.";
                return null;
            }

            int width = image.getWidth();
            int height = image.getHeight();

            int[] pixels = image.getRGB(
                    0, 0, width, height, null, 0, width);

            RGBLuminanceSource source =
                    new RGBLuminanceSource(width, height, pixels);

            BinaryBitmap bitmap =
                    new BinaryBitmap(new HybridBinarizer(source));

            String text = new QRCodeReader()
                    .decode(bitmap)
                    .getText();

            url = validateUrl(text);

        } catch (IOException e) {
            errorMessage = "Could not read the image file.";

        } catch (ReaderException e) {
            errorMessage = "No readable QR code found.";

        } catch (IllegalArgumentException e) {
            errorMessage = "Invalid web address.";
        }

        return url;
    }

    // Validates the text extracted from a QR code.
    private String validateUrl(String text) {

        if (text == null || text.isBlank()) {
            errorMessage = "QR code is empty.";
            return null;
        }

        String address = text.trim();

        // Add HTTPS when the QR code contains a domain without a protocol.
        if (!address.matches("(?i)^https?://.*")) {

            // Reject unsupported protocols.
            if (address.contains("://")) {
                errorMessage = "Only HTTP and HTTPS links are supported.";
                return null;
            }

            address = "https://" + address;
        }

        try {
            URI link = URI.create(address);

            String scheme = link.getScheme();

            if (scheme == null
                    || (!scheme.equalsIgnoreCase("http")
                    && !scheme.equalsIgnoreCase("https"))) {

                errorMessage = "Only HTTP and HTTPS links are supported.";
                return null;
            }

            if (link.getHost() == null
                    || link.getUserInfo() != null
                    || link.getRawAuthority().endsWith(":")
                    || link.getPort() == 0
                    || link.getPort() > 65535) {

                errorMessage = "Invalid web address.";
                return null;
            }

            return address;

        } catch (IllegalArgumentException e) {
            errorMessage = "Invalid web address.";
            return null;
        }
    }

    // Scans an uploaded QR image.
    public ScanResult scanQRResult(String imagePath) {

        String scannedUrl = scanQR(imagePath);

        if (scannedUrl == null) {
            ScanResult result = new ScanResult("QR Code");
            result.markFailed(getErrorMessage());
            return result;
        }

        return scanScannedUrl(scannedUrl);
    }

    // Scans text extracted from a QR code using the frontend camera.
    public ScanResult scanQRTextResult(String text) {

        url = null;
        errorMessage = null;

        String scannedUrl = validateUrl(text);

        if (scannedUrl == null) {
            ScanResult result = new ScanResult("QR Code");
            result.markFailed(getErrorMessage());
            return result;
        }

        url = scannedUrl;

        return scanScannedUrl(scannedUrl);
    }

    // Uses URLScanner to perform the complete URL scan.
    private ScanResult scanScannedUrl(String scannedUrl) {

        URLScanner urlScanner = new URLScanner();

        ScanResult urlResult = urlScanner.scanURL(scannedUrl);

        ScanResult result = new ScanResult("QR Code");

        if (!urlResult.isSuccessful()) {
            result.markFailed(urlResult.getErrorMessage());
            return result;
        }

        // Reuse all findings from URLScanner.
        for (ScanFinding finding : urlResult.getFindings()) {
            result.addFinding(finding);
        }

        // Reuse the URL risk assessment.
        RiskAssessment assessment = urlResult.getRiskAssessment();
        result.setRiskAssessment(assessment);

        result.markSuccessful();

        return result;
    }

    public String getUrl() {
        return url;
    }

    public String getErrorMessage() {
        return errorMessage;
    }
}
