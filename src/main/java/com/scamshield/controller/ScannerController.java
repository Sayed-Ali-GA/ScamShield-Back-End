
package com.scamshield.controller;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.scamshield.scanner.EmailScanner;
import com.scamshield.scanner.QRScanner;
import com.scamshield.scanner.SMSScanner;
import com.scamshield.scanner.URLScanner;
import com.scamshield.service.ScanResult;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

// Handles requests coming from the frontend.
public class ScannerController implements HttpHandler {

    // Converts Java objects into JSON responses.
    private final Gson gson = new Gson();

    // Scanner responsible for analyzing SMS messages.
    private final SMSScanner smsScanner;

    // Scanner responsible for analyzing email messages.
    private final EmailScanner emailScanner;

    // Scanner responsible for checking URLs.
    private final URLScanner urlScanner;

    // Scanner responsible for reading QR code images.
    private final QRScanner qrScanner;

    // Receives the scanners that this controller will use.
    public ScannerController(
            SMSScanner smsScanner,
            EmailScanner emailScanner,
            URLScanner urlScanner,
            QRScanner qrScanner) {

        this.smsScanner = smsScanner;
        this.emailScanner = emailScanner;
        this.urlScanner = urlScanner;
        this.qrScanner = qrScanner;
    }

    // Handles incoming HTTP requests from the frontend.
    @Override
    public void handle(HttpExchange exchange) throws IOException {

// Allow requests from the deployed frontend.
        String frontendUrl = System.getenv().getOrDefault(
                "FRONTEND_URL",
                "http://localhost:5173"
        );

        exchange.getResponseHeaders().set(
                "Access-Control-Allow-Origin", frontendUrl
        );

        exchange.getResponseHeaders().set(
                "Access-Control-Allow-Methods", "POST, OPTIONS"
        );

        exchange.getResponseHeaders().set(
                "Access-Control-Allow-Headers", "Content-Type"
        );

        exchange.getResponseHeaders().set(
                "Vary", "Origin"
        );

        // Handle the browser's CORS preflight request.
        if (exchange.getRequestMethod().equalsIgnoreCase("OPTIONS")) {
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
            return;
        }

        // Only accept POST requests.
        if (!exchange.getRequestMethod().equalsIgnoreCase("POST")) {
            sendJson(exchange, 405,
                    "{\"error\":\"Only POST requests are allowed.\"}");
            return;
        }

        // Get the requested API endpoint.
        String path = exchange.getRequestURI().getPath();

        try {

            // Select the appropriate scanner based on the endpoint.
            switch (path) {

                case "/api/scan/sms" -> handleSMS(exchange);

                case "/api/scan/email" -> handleEmail(exchange);

                case "/api/scan/url" -> handleURL(exchange);

                case "/api/scan/qr" -> handleQR(exchange);

                // Return an error for unknown endpoints.
                default -> sendJson(exchange, 404,
                        "{\"error\":\"API endpoint not found.\"}");
            }

        } catch (IllegalArgumentException e) {

            // Return an error if the request contains invalid data.
            sendJson(exchange, 400,
                    "{\"error\":\"Invalid request data.\"}");

        } catch (Exception e) {

            // Return an error if the backend encounters an unexpected problem.
            sendJson(exchange, 500,
                    "{\"error\":\"An internal server error occurred.\"}");
        }
    }

    // Handles SMS scanning requests.
    private void handleSMS(HttpExchange exchange) throws IOException {

        // Read the JSON sent by the frontend.
        byte[] requestBody = exchange.getRequestBody().readNBytes(
                1024 * 1024 + 1);

        // Reject requests larger than 1 MB.
        if (requestBody.length > 1024 * 1024) {
            sendJson(exchange, 413,
                    "{\"error\":\"SMS request is too large.\"}");
            return;
        }

        // Convert the request body into a JSON object.
        JsonObject request = JsonParser.parseString(
                        new String(requestBody, StandardCharsets.UTF_8))
                .getAsJsonObject();

        // Extract the SMS message.
        String message = request.has("message")
                && !request.get("message").isJsonNull()
                ? request.get("message").getAsString()
                : null;

        // Reject empty messages.
        if (message == null || message.isBlank()) {
            sendJson(exchange, 400,
                    "{\"error\":\"SMS message is required.\"}");
            return;
        }

        // Send the message to the SMS scanner.
        ScanResult result = smsScanner.scanSMS(message);

        // Return the scan result as JSON.
        sendJson(exchange, 200, gson.toJson(result));
    }

    // Handles email file upload requests.
    private void handleEmail(HttpExchange exchange) throws IOException {

        // Read the uploaded email file.
        byte[] emailFile = exchange.getRequestBody().readNBytes(
                5 * 1024 * 1024 + 1);

        // Reject files larger than 5 MB.
        if (emailFile.length > 5 * 1024 * 1024) {
            sendJson(exchange, 413,
                    "{\"error\":\"Email file exceeds the 5 MB limit.\"}");
            return;
        }

        // Pass the uploaded email to the email scanner.
        ScanResult result = scanEmail(emailFile);

        // Return the scan result as JSON.
        sendJson(exchange, 200, gson.toJson(result));
    }

   // Handles URL scanning requests.
private void handleURL(HttpExchange exchange) throws IOException {

    // Read the JSON sent by the frontend.
    byte[] requestBody = exchange.getRequestBody().readNBytes(
            1024 * 1024 + 1);

    // Reject requests larger than 1 MB.
    if (requestBody.length > 1024 * 1024) {
        sendJson(exchange, 413,
                "{\"error\":\"URL request is too large.\"}");
        return;
    }

    // Convert the request body into a JSON object.
    JsonObject request = JsonParser.parseString(
                    new String(requestBody, StandardCharsets.UTF_8))
            .getAsJsonObject();

    // Extract the URL.
    String url = request.has("url")
            && !request.get("url").isJsonNull()
            ? request.get("url").getAsString()
            : null;

    // Reject empty URLs.
    if (url == null || url.isBlank()) {
        sendJson(exchange, 400,
                "{\"error\":\"URL is required.\"}");
        return;
    }

    // Perform the complete URL scan.
    ScanResult result = urlScanner.scanURL(url);

    // Return the complete scan result as JSON.
    sendJson(exchange, 200, gson.toJson(result));
}

   
    // Handles QR image uploads and QR text from the camera.
    private void handleQR(HttpExchange exchange) throws IOException {

        byte[] requestBody = exchange.getRequestBody().readNBytes(
                5 * 1024 * 1024 + 1);

        if (requestBody.length > 5 * 1024 * 1024) {
            sendJson(exchange, 413,
                    "{\"error\":\"QR request exceeds the 5 MB limit.\"}");
            return;
        }

        if (requestBody.length == 0) {
            sendJson(exchange, 400,
                    "{\"error\":\"QR input is empty.\"}");
            return;
        }

        String contentType = exchange.getRequestHeaders()
                .getFirst("Content-Type");

        ScanResult result;

        if (contentType != null
                && contentType.toLowerCase().startsWith("application/json")) {

            try {
                JsonObject request = JsonParser.parseString(
                        new String(requestBody, StandardCharsets.UTF_8))
                        .getAsJsonObject();

                String text = request.has("text")
                        && !request.get("text").isJsonNull()
                        ? request.get("text").getAsString()
                        : null;

                result = qrScanner.scanQRTextResult(text);

            } catch (RuntimeException e) {
                sendJson(exchange, 400,
                        "{\"error\":\"Invalid QR JSON request.\"}");
                return;
            }

        } else {
            result = scanQR(requestBody);
        }

        sendJson(exchange, 200, gson.toJson(result));
    }


    // Sends an uploaded email file to the email scanner.
    public synchronized ScanResult scanEmail(byte[] emailFile) {

        // Create a result in case the email cannot be processed.
        ScanResult result = new ScanResult("EMAIL");

        // Reject empty email files.
        if (emailFile == null || emailFile.length == 0) {
            result.markFailed("Email file is empty.");
            return result;
        }

        // Store the temporary file path.
        Path temporaryFile = null;

        try {
            // Create a temporary email file.
            temporaryFile = Files.createTempFile(
                    "scamshield-email-", ".eml");

            // Write the uploaded email data into the temporary file.
            Files.write(temporaryFile, emailFile);

            // Load the email using the existing EmailScanner method.
            String loadingResult = emailScanner.testEmail(
                    temporaryFile.toString());

            // Stop if the email could not be loaded.
            if (!loadingResult.equals("Email loaded successfully")) {
                result.markFailed(loadingResult);
                return result;
            }

            // Analyze the loaded email.
            return emailScanner.scanEmail();

        } catch (IOException e) {

            // Record an error if the temporary file cannot be processed.
            result.markFailed("Email file error: " + e.getMessage());
            return result;

        } finally {

            // Delete the temporary email file after processing.
            if (temporaryFile != null) {
                try {
                    Files.deleteIfExists(temporaryFile);
                } catch (IOException e) {
                    System.err.println(
                            "Could not delete temporary email file.");
                }
            }
        }
    }

    // Sends an uploaded QR image to the QR scanner.
    public synchronized ScanResult scanQR(byte[] qrImage) {

        // Create a result in case the image cannot be processed.
        ScanResult result = new ScanResult("QR Code");

        // Reject empty image files.
        if (qrImage == null || qrImage.length == 0) {
            result.markFailed("QR image file is empty.");
            return result;
        }

        // Store the temporary image path.
        Path temporaryFile = null;

        try {
            // Create a temporary image file.
            temporaryFile = Files.createTempFile(
                    "scamshield-qr-", ".png");

            // Write the uploaded image data into the temporary file.
            Files.write(temporaryFile, qrImage);

            // Analyze the QR image using the existing QR scanner.
            return qrScanner.scanQRResult(temporaryFile.toString());

        } catch (IOException e) {

            // Record an error if the image cannot be processed.
            result.markFailed("QR image error: " + e.getMessage());
            return result;

        } finally {

            // Delete the temporary image file after processing.
            if (temporaryFile != null) {
                try {
                    Files.deleteIfExists(temporaryFile);
                } catch (IOException e) {
                    System.err.println(
                            "Could not delete temporary QR image.");
                }
            }
        }
    }

    // Sends an HTTP response containing JSON.
    private void sendJson(
            HttpExchange exchange,
            int statusCode,
            String response) throws IOException {

        // Tell the frontend that the response contains JSON.
        exchange.getResponseHeaders().set(
                "Content-Type", "application/json; charset=UTF-8");

        // Convert the response into bytes.
        byte[] responseBytes = response.getBytes(
                StandardCharsets.UTF_8);

        // Send the HTTP status and response length.
        exchange.sendResponseHeaders(statusCode, responseBytes.length);

        // Write the response body.
        exchange.getResponseBody().write(responseBytes);

        // Close the HTTP exchange.
        exchange.close();
    }
}