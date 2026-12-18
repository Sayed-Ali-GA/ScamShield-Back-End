
package com.scamshield.scanner;

import java.io.FileInputStream;
import java.io.IOException;
import java.util.Properties;

import jakarta.mail.Address;
import jakarta.mail.MessagingException;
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

        } catch (MessagingException | IOException e) {
            return "Email Test Error: " + e.getMessage();
        }
    }

    // Method 2 to test email sender *(from how?)* extraction from the loaded email.
    public String testEmailSender() {
        try{
            if (message == null) {
                return "Email Error: No email loaded";
            }

            Address[] senders = message.getFrom();
            if (senders == null || senders.length == 0) {
                return "Email Error: No sender found";
            }   
            return "Email sender: " + senders[0].toString();

        }catch (MessagingException e) {
            return "Email Scanner Error: " + e.getMessage();
         }
    }


    // Method 3 to test email reply-to extraction from the loaded email.
    public String testReplyToHow()   {

        try {
            //  To be sure that the email is loaded before attempting to extract the reply-to address.
                if (message == null) {
                    return "Error: No email loaded";
                }

            Address[] replyTo = message.getReplyTo();

            if (replyTo == null || replyTo.length == 0) {
                return "No Reply-To address found";
            }
            return replyTo[0].toString();

        }catch (MessagingException e) {
            return "Reply To How Error: " + e.getMessage();
         }
    }

}
