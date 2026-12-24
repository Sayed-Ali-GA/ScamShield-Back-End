package com.scamshield;

import java.io.IOException;
import java.net.InetSocketAddress;

import com.scamshield.controller.ScannerController;
import com.scamshield.scanner.AIScanner;
import com.scamshield.scanner.EmailScanner;
import com.scamshield.scanner.QRScanner;
import com.scamshield.scanner.SMSScanner;
import com.scamshield.scanner.URLScanner;
import com.sun.net.httpserver.HttpServer;

// Starts the ScamShield API server.
public class ApiServer {

    public static void main(String[] args) throws IOException {

        // One AI scanner shared by all scanners.
        AIScanner aiScanner = new AIScanner();

        SMSScanner smsScanner = new SMSScanner(aiScanner);
        EmailScanner emailScanner = new EmailScanner(aiScanner);
        URLScanner urlScanner = new URLScanner(aiScanner);
        QRScanner qrScanner = new QRScanner(urlScanner);

        ScannerController controller = new ScannerController(
                smsScanner,
                emailScanner,
                urlScanner,
                qrScanner
        );

        // Create the HTTP server on port 8080.
        HttpServer server = HttpServer.create(new InetSocketAddress(8080), 0);
        server.createContext("/api", controller);
        server.start();

        System.out.println("ScamShield API is running!");
        System.out.println("Server address: http://localhost:8080");
    }
}