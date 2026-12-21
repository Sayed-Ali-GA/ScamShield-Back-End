package com.scamshield.scanner;

import com.google.zxing.BinaryBitmap;
import com.google.zxing.ReaderException;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;

import com.scamshield.model.FindingSeverity;
import com.scamshield.model.RiskAnalyzer;
import com.scamshield.model.ScanFinding;
import com.scamshield.service.ScanResult;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;
import java.net.URI;

public class QRScanner {

    private String url;
    private String errorMessage;

    // Reads QR code from the image
    public String scanQR(String imagePath) {

        // Clears last result so a failed scan doesn't return an old URL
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

            // Converts QR code image to black & white data that ZXing can read
            int width = image.getWidth();
            int height = image.getHeight();
            int[] pixels = image.getRGB(0, 0, width, height, null, 0, width);
            RGBLuminanceSource source = new RGBLuminanceSource(width, height, pixels);
            BinaryBitmap bitmap = new BinaryBitmap(new HybridBinarizer(source));

            String text = new QRCodeReader().decode(bitmap).getText().strip();

            // Adds HTTPS when the QR code contains a bare domain
            boolean hasProtocol = text.matches("(?i)^https?://.*");
            String address = hasProtocol ? text : "https://" + text;
            URI link = URI.create(address);

            if (link.getHost() == null || link.getRawAuthority().endsWith(":")
                    || link.getPort() == 0 || link.getPort() > 65535) {
                errorMessage = "Invalid web address.";
            } else if (!hasProtocol && (!link.getHost().contains(".") || link.getUserInfo() != null)) {
                errorMessage = "The QR code must contain a web address.";
            } else {
                url = address;
            }

        } catch (IOException e) {
            errorMessage = "Could not read the image file.";
        } catch (ReaderException e) {
            errorMessage = "No readable QR code found.";
        } catch (IllegalArgumentException e) {
            errorMessage = "Invalid web address.";
        }

        return url;
    }

    // Connects QR scanning to the risk assessment system
    public ScanResult scanQRResult(String imagePath) {

        // Creates a result to store the QR scan findings
        ScanResult result = new ScanResult("QR Code");

        // Reads and validates the QR code using the existing method
        String scannedUrl = scanQR(imagePath);

        // Stops if the QR code could not be decoded or validated
        if (scannedUrl == null) {
            result.markFailed(getErrorMessage());
            return result;
        }

        // Creates a URLScanner to reuse the existing URL checking methods
        URLScanner urlScanner = new URLScanner();

        // Checks the URL protocol
        String protocolResult = urlScanner.testHttpProtocol(scannedUrl);

        if (protocolResult.startsWith("HTTPS")) {

            // HTTPS encrypts the connection but does not guarantee that the website is trustworthy
            result.addFinding(new ScanFinding(
                    "HTTPS protocol detected",
                    "The URL uses HTTPS. This encrypts the connection but does not prove that the website is trustworthy: " + scannedUrl,
                    FindingSeverity.INFORMATIONAL,
                    "URLScanner"
            ));

        } else if (protocolResult.startsWith("HTTP")) {

            // HTTP does not encrypt the connection
            result.addFinding(new ScanFinding(
                    "HTTP protocol detected",
                    "The URL uses HTTP, which does not encrypt the connection: " + scannedUrl,
                    FindingSeverity.LOW,
                    "URLScanner"
            ));
        }

        // Checks if the domain belongs to an official company
        String domainResult = urlScanner.testOfficialDomain(scannedUrl);

        if (domainResult.startsWith("Official Domain:")) {

            // The domain was found in the official domains list
            result.addFinding(new ScanFinding(
                    "Recognized official domain",
                    domainResult,
                    FindingSeverity.INFORMATIONAL,
                    "URLScanner"
            ));

        } else if (domainResult.startsWith("Unknown Domain:")) {

            // The domain was not found in the official domains list
            // This does not automatically mean the website is malicious
            result.addFinding(new ScanFinding(
                    "Unrecognized domain",
                    domainResult,
                    FindingSeverity.LOW,
                    "URLScanner"
            ));

        } else {

            // The domain check could not be completed
            result.addFinding(new ScanFinding(
                    "Domain verification unavailable",
                    domainResult,
                    FindingSeverity.INFORMATIONAL,
                    "URLScanner"
            ));
        }

        // Uses RiskAnalyzer to calculate the overall risk
        RiskAnalyzer riskAnalyzer = new RiskAnalyzer();

        result.setRiskAssessment(riskAnalyzer.analyze(result.getFindings()));

        // Marks the scan as successfully completed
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
