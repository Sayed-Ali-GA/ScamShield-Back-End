package com.scamshield.scanner;
import com.scamshield.service.GoogleSafeBrowsingService;
// import com.scamshield.scanner.URLScanner;

import java.io.FileInputStream;
import java.io.IOException;
import java.util.Properties;

import jakarta.mail.Address;
import jakarta.mail.MessagingException;
import jakarta.mail.Session;
import jakarta.mail.internet.MimeMessage;
import jakarta.mail.Multipart;
import jakarta.mail.BodyPart;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.jsoup.select.Elements;

public class EmailScanner {

    private MimeMessage message;
    private final URLScanner urlScanner = new URLScanner();
    private final GoogleSafeBrowsingService safeBrowsing = new GoogleSafeBrowsingService();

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

    public boolean emailNotLoaded() {
        return message == null;
    }

    // Method 2 to test email sender *(from how?)* extraction from the loaded email.
    public String testEmailSender() {
        try{
            if (emailNotLoaded()) {
                return "Email Sender Error: No email loaded";
            }

            Address[] senders = message.getFrom();
            if (senders == null || senders.length == 0) {
                return "Email Sender Error: No sender found";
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
                if (emailNotLoaded()) {
                return "Email Reply-To Error: No email loaded";
            }

            Address[] replyTo = message.getReplyTo();

            if (replyTo == null || replyTo.length == 0) {
                return "Email Reply-To Error: No reply-to address found";
            }
            return replyTo[0].toString();

        }catch (MessagingException e) {
            return "Reply To How Error: " + e.getMessage();
         }
    }

    
    // Method 4 to test email subject extraction from the loaded email.
    private String extractEmailContent(Object content) throws MessagingException, IOException {
            StringBuilder emailContent = new StringBuilder();

        if (content instanceof String text) {
            emailContent.append(text);
        } else if (content instanceof Multipart multipart) {

            for (int i = 0; i < multipart.getCount(); i++) {
                BodyPart bodyPart = multipart.getBodyPart(i);

                if (bodyPart.isMimeType("text/plain") ||
                    bodyPart.isMimeType("text/html")) {

                    emailContent.append(
                        extractEmailContent(bodyPart.getContent())
                    );
                }
            }
        }
        return emailContent.toString();
    }

// Method 5 to test email content extraction from the loaded email.
    public String testEmailContent(){

        try {
            if (emailNotLoaded()) {
                return "Email Content Error: No email loaded";
            }

            String subject = message.getSubject();
            String emailContent = extractEmailContent(message.getContent());

            return "Subject: " + subject + "\n\n" + emailContent;
        }catch (MessagingException | IOException e) {
            return "Email Content Error: " + e.getMessage();
         }
    }


    // Method 6 to test email URLs extraction from the loaded email.
    public String testEmailUrls() {
        try {
            if (emailNotLoaded()) {
                return "Email URLs Error: No email loaded";
            }

            String emailContent = extractEmailContent(message.getContent());

            Pattern pattern = Pattern.compile(
                "(https?://[^\\s<>\"']+)",
                Pattern.CASE_INSENSITIVE
            );

            Matcher matcher = pattern.matcher(emailContent);
            StringBuilder result = new StringBuilder();
            int count = 0;

            while (matcher.find()) {

                String url = matcher.group();
                count++;

                result.append("\nURL ").append(count)
                    .append(": ").append(url).append("\n");

                result.append("URL Status: ")
                    .append(urlScanner.testUrl(url)).append("\n");

                result.append("Protocol: ")
                    .append(urlScanner.testHttpProtocol(url)).append("\n");

                result.append("Official Domain: ")
                    .append(urlScanner.testOfficialDomain(url)).append("\n");

                result.append("Google Safe Browsing: ")
                        .append(safeBrowsing.checkUrl(url)).append("\n");

                result.append("-------------------------\n");
            }

            return count == 0 ? "No URLs found" : result.toString();

        } catch (MessagingException | IOException e) {
            return "Email URLs Error: " + e.getMessage();
        }
    }

// Method 7 to test email links extraction from the loaded email.
    public String testEmailLinks() {
        try {
            if (emailNotLoaded()) {
                return "Email Links Error: No email loaded";
            }

            String html = extractEmailHTML(message.getContent());

            if (html.isEmpty()) {
                return "No HTML content found";
            }

            Document document = Jsoup.parse(html);
            Elements links = document.select("a[href]");
            StringBuilder result = new StringBuilder();

            for (Element link : links) {
                result.append("Visible Text: ")
                    .append(link.text())
                    .append("\n");

                result.append("Actual URL: ")
                    .append(link.attr("href"))
                    .append("\n\n");
            }
            return result.isEmpty() ? "No links found" : result.toString();

        } catch (MessagingException | IOException e) {
            return "Email Links Error: " + e.getMessage();
         }
    }
        private String extractEmailHTML(Object content)
            throws MessagingException, IOException {

            if (content instanceof String text) {

                if (text.contains("<html") || text.contains("<body")) {
                    return text;
                }

            } else if (content instanceof Multipart multipart) {

                for (int i = 0; i < multipart.getCount(); i++) {
                    BodyPart bodyPart = multipart.getBodyPart(i);

                    if (bodyPart.isMimeType("text/html")) {
                        return bodyPart.getContent().toString();
                    }

                    if (bodyPart.isMimeType("multipart/*")) {
                        String html = extractEmailHTML(bodyPart.getContent());
                        if (!html.isEmpty()) {
                            return html;
                        }
                    }
                }
            }
            return "";
    }

}
