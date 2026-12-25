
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

public class ApiServer {

    public static void main(String[] args) throws IOException {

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

        int port = Integer.parseInt(
                System.getenv().getOrDefault("PORT", "8080")
        );

        HttpServer server = HttpServer.create(
                new InetSocketAddress("0.0.0.0", port), 0
        );

        server.createContext("/api", controller);
        server.start();

        System.out.println("ScamShield API is running!");
        System.out.println("Server port: " + port);
    }
}


// ** Run: ** java -jar target/ScamShield-Back-End-1.0-SNAPSHOT.jar