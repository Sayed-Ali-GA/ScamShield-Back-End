
package com.scamshield;

import com.scamshield.controller.ScannerController;
import com.scamshield.scanner.AIScanner;
import com.scamshield.scanner.SMSScanner;
import com.scamshield.scanner.EmailScanner;
import com.scamshield.scanner.URLScanner;
import com.scamshield.scanner.QRScanner;

import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;

// Starts the ScamShield API server.
public class ApiServer {

    public static void main(String[] args) throws IOException {

        // Create one shared AI scanner.
        AIScanner aiScanner = new AIScanner();

        // Create the scanners.
        // SMS and Email will both use the same AI scanner.
        SMSScanner smsScanner = new SMSScanner(aiScanner);
        EmailScanner emailScanner = new EmailScanner(aiScanner);

        // These scanners remain unchanged.
        URLScanner urlScanner = new URLScanner();
        QRScanner qrScanner = new QRScanner();

        // Give all four scanners to the controller.
        ScannerController controller = new ScannerController(
                smsScanner,
                emailScanner,
                urlScanner,
                qrScanner
        );

        // Create the HTTP server on port 8080.
        HttpServer server = HttpServer.create(
                new InetSocketAddress(8080), 0);

        // Register the controller to handle API requests.
        server.createContext("/api", exchange -> {

            // Forward the HTTP request to the controller.
            controller.handle(exchange);

        });

        // Start accepting API requests.
        server.start();

        System.out.println("ScamShield API is running!");
        System.out.println("Server address: http://localhost:8080");
    }
}
