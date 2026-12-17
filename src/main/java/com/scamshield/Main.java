
package com.scamshield;

import com.scamshield.scanner.URLScanner;

public class Main {
    public static void main(String[] args) {

        URLScanner scanner = new URLScanner();

        String url = "https://testsafebrowsing.appspot.com/s/phishing.html";

        // Method 1: Test URL
        System.out.println("1. URL Test:");
        System.out.println(scanner.testUrl(url));

        // Method 2: Test Domain IP Address
        System.out.println("\n2. IP Address:");
        String ipAddress = scanner.testDomainIPAddress(url);
        System.out.println(ipAddress);

        // Method 3: Test Hosting
        System.out.println("\n3. Hosting:");
        if (ipAddress != null && !ipAddress.startsWith("Error")) {
            System.out.println(scanner.testHosting(ipAddress));
        } else {
            System.out.println("Hosting check skipped: IP address unavailable");
        }

        // Method 4: Test HTTP Protocol
        System.out.println("\n4. HTTP Protocol:");
        System.out.println(scanner.testHttpProtocol(url));

        // Method 5: Test Official Domain
        System.out.println("\n5. Official Domain:");
        System.out.println(scanner.testOfficialDomain(url));
    }
}
