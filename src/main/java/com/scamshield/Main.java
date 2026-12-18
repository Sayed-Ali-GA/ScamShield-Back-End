package com.scamshield;

import com.scamshield.scanner.EmailScanner;

public class Main {

    public static void main(String[] args) {

        EmailScanner scanner = new EmailScanner();

    System.out.println(scanner.testEmail("src/main/resources/emails/test.eml"));

System.out.println(scanner.testEmailUrls());
    }
}