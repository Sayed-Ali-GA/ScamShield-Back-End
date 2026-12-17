
package com.scamshield;

import com.scamshield.service.GoogleSafeBrowsingService;

public class Main {

    public static void main(String[] args) {

        GoogleSafeBrowsingService safeBrowsing =
                new GoogleSafeBrowsingService();

        String testUrl =
                "https://testsafebrowsing.appspot.com/s/phishing.html";

        System.out.println("\n6. Google Safe Browsing:");
        System.out.println(safeBrowsing.checkUrl(testUrl));
    }
}
