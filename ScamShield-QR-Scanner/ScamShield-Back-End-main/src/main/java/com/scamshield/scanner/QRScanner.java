package com.scamshield.scanner;

import com.google.zxing.BinaryBitmap;
import com.google.zxing.ReaderException;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;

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

    public String getUrl() {
        return url;
    }

    public String getErrorMessage() {
        return errorMessage;
    }
}
