
package com.scamshield.scanner;

import java.io.FileInputStream;
import java.util.Properties;

import jakarta.mail.Session;
import jakarta.mail.internet.MimeMessage;

public class EmailScanner {

    private MimeMessage message;

// Method 1 to test email loading from a file path.
    public String testEmail(String filePath) {

        try {
            Properties properties = new Properties();
            Session session = Session.getDefaultInstance(properties);

            try (FileInputStream input = new FileInputStream(filePath)) {
                    message = new MimeMessage(session, input);
            }
            return "Email loaded successfully";

        } catch (Exception e) {
            return "Email Error: " + e.getMessage();
        }
    }
}
