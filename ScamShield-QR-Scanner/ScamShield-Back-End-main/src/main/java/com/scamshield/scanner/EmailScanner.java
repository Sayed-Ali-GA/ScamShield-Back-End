package com.scamshield.scanner;
import com.scamshield.model.FindingSeverity;
import com.scamshield.model.RiskAnalyzer;
import com.scamshield.model.ScanFinding;
import com.scamshield.service.GoogleSafeBrowsingService;
import com.scamshield.service.ScanResult;

import java.io.FileInputStream;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.Set;
import java.util.logging.Logger;

import jakarta.mail.Address;
import jakarta.mail.MessagingException;
import jakarta.mail.Session;
import jakarta.mail.internet.InternetAddress;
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

    private static final Logger LOGGER = Logger.getLogger(EmailScanner.class.getName());
    private static final String SOURCE = "EmailScanner";
    private static final int MAX_URLS = 10;
    private static final int MAX_LINK_FINDINGS = 3;

    private static final Pattern URL_PATTERN =
            Pattern.compile("(https?://[^\\s<>\"']+)", Pattern.CASE_INSENSITIVE);

    // Link text that itself looks like a web address (e.g. "www.bank.com").
    private static final Pattern LOOKS_LIKE_URL =
            Pattern.compile("^(https?://)?[a-z0-9-]+(\\.[a-z0-9-]+)+(/\\S*)?$", Pattern.CASE_INSENSITIVE);

    private MimeMessage message;
    private final URLScanner urlScanner = new URLScanner();
    private final RiskAnalyzer riskAnalyzer = new RiskAnalyzer();
    private final GoogleSafeBrowsingService safeBrowsing;
    private final AIScanner aiScanner;

    public EmailScanner() {
        this(new AIScanner());
    }

    public EmailScanner(AIScanner aiScanner) {
        this.aiScanner = aiScanner;
        this.safeBrowsing = createSafeBrowsing();
    }

    // Safe Browsing is optional: a missing key must not break the whole scanner.
    private static GoogleSafeBrowsingService createSafeBrowsing() {
        try {
            return new GoogleSafeBrowsingService();
        } catch (IllegalStateException e) {
            LOGGER.warning("Google Safe Browsing disabled: " + e.getMessage());
            return null;
        }
    }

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

    
    
    // Method 4 to extract email content from the loaded email.
    private String extractEmailContent(Object content) throws MessagingException, IOException {
        StringBuilder emailContent = new StringBuilder();

        if (content instanceof String text) {
            emailContent.append(text);

        } else if (content instanceof Multipart multipart) {

            for (int i = 0; i < multipart.getCount(); i++) {
                BodyPart bodyPart = multipart.getBodyPart(i);

                if (bodyPart.isMimeType("text/plain") ||
                        bodyPart.isMimeType("text/html") ||
                        bodyPart.isMimeType("multipart/*")) {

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
                        .append(safeBrowsing == null
                                ? "Skipped: API key missing"
                                : safeBrowsing.checkUrl(url))
                        .append("\n");

                result.append("-------------------------\n");
            }

            return count == 0 ? "No URLs found" : result.toString();

        } catch (MessagingException | IOException e) {
            return "Email URLs Error: " + e.getMessage();
        }
    }


    // Method 8 to analyze the email wording using AI.
    public String testEmailAI() {
        try {
            if (emailNotLoaded()) {
                return "Email AI Error: No email loaded";
            }

            if (!aiScanner.isAvailable()) {
                return "AI scan skipped: AI_API_KEY or AI_MODEL is missing";
            }

            String subject = message.getSubject();
            String body = extractEmailContent(message.getContent());

            // Remove HTML tags so the AI reads clean text and the 4000-character limit isn't wasted.
            String cleanBody = Jsoup.parse(body).text();

            List<ScanFinding> findings =
                    aiScanner.analyze("Subject: " + subject + "\n\n" + cleanBody);

            if (findings.isEmpty()) {
                return "AI found nothing suspicious";
            }

            StringBuilder result = new StringBuilder();
            for (ScanFinding f : findings) {
                result.append(f.getSeverity()).append(" - ")
                      .append(f.getTitle()).append("\n")
                      .append(f.getDescription()).append("\n\n");
            }
            return result.toString();

        } catch (MessagingException | IOException e) {
            return "Email AI Error: " + e.getMessage();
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

    // ------------------------------------------------------------------
    // Full email scan (same pattern as SMSScanner.scanSMS)
    // ------------------------------------------------------------------

    public ScanResult scanEmail() {

        ScanResult result = new ScanResult("EMAIL");

        if (emailNotLoaded()) {
            result.markFailed("No email loaded.");
            return result;
        }

        try {
            String subject = message.getSubject() == null ? "" : message.getSubject();
            String rawContent = extractEmailContent(message.getContent());
            String cleanBody = Jsoup.parse(rawContent).text();

            checkSender(result);
            checkLinkMismatch(result);
            checkUrls(result, rawContent);

            // AI analysis of the wording. If unavailable, an INFORMATIONAL finding is returned.
            for (ScanFinding aiFinding
                    : aiScanner.analyze("Subject: " + subject + "\n\n" + cleanBody)) {
                result.addFinding(aiFinding);
            }

            result.setRiskAssessment(riskAnalyzer.analyze(result.getFindings()));
            result.markSuccessful();

        } catch (MessagingException | IOException e) {
            result.markFailed("Email scan error: " + e.getMessage());
        }

        return result;
    }

    // Sender checks: missing sender, or replies redirected to another domain.
    private void checkSender(ScanResult result) throws MessagingException {

        String fromDomain = domainOf(message.getFrom());
        String replyDomain = domainOf(message.getReplyTo());

        if (fromDomain == null) {
            result.addFinding(new ScanFinding(
                    "Missing or invalid sender",
                    "The email has no readable sender address.",
                    FindingSeverity.MEDIUM, SOURCE));
            return;
        }

        if (replyDomain != null && !replyDomain.equals(fromDomain)) {
            result.addFinding(new ScanFinding(
                    "Reply-To differs from sender",
                    "The email is sent from @" + fromDomain
                            + " but replies go to @" + replyDomain + ".",
                    FindingSeverity.MEDIUM, SOURCE));
        }
    }

    // Classic phishing trick: the link shows one address but opens another.
    private void checkLinkMismatch(ScanResult result) throws MessagingException, IOException {

        String html = extractEmailHTML(message.getContent());
        if (html.isEmpty()) {
            return;
        }

        int reported = 0;

        for (Element link : Jsoup.parse(html).select("a[href]")) {
            if (reported >= MAX_LINK_FINDINGS) {
                break;
            }

            String visible = link.text().trim();
            if (!LOOKS_LIKE_URL.matcher(visible).matches()) {
                continue;
            }

            String visibleHost = hostOf(visible.matches("(?i)^https?://.*")
                    ? visible : "https://" + visible);
            String actualHost = hostOf(link.attr("href").trim());

            if (visibleHost == null || actualHost == null) {
                continue;
            }

            if (!sameSite(visibleHost, actualHost)) {
                result.addFinding(new ScanFinding(
                        "Link text does not match its destination",
                        "The link shows \"" + visible + "\" but actually opens " + actualHost + ".",
                        FindingSeverity.HIGH, SOURCE));
                reported++;
            }
        }
    }

    // URL checks: protocol, official domain, and Google Safe Browsing (if configured).
    // Note: we do NOT visit the links (testUrl) to avoid contacting malicious servers.
    private void checkUrls(ScanResult result, String content) {

        Set<String> urls = new LinkedHashSet<>();
        Matcher matcher = URL_PATTERN.matcher(content);

        while (matcher.find() && urls.size() < MAX_URLS) {
            urls.add(matcher.group().replaceAll("[.,!?;:]+$", ""));
        }

        if (urls.isEmpty()) {
            result.addFinding(new ScanFinding(
                    "No URLs found",
                    "No HTTP or HTTPS links were detected in the email.",
                    FindingSeverity.INFORMATIONAL, SOURCE));
            return;
        }

        if (safeBrowsing == null) {
            result.addFinding(new ScanFinding(
                    "Safe Browsing unavailable",
                    "Links were not checked against Google Safe Browsing (API key missing).",
                    FindingSeverity.INFORMATIONAL, SOURCE));
        }

        for (String url : urls) {

            if (urlScanner.testHttpProtocol(url).equals("HTTP - Not Secure")) {
                result.addFinding(new ScanFinding(
                        "Insecure HTTP connection",
                        "The URL uses HTTP instead of HTTPS: " + url,
                        FindingSeverity.LOW, SOURCE));
            }

            String domainResult = urlScanner.testOfficialDomain(url);

            if (domainResult.startsWith("Official Domain:")) {
                result.addFinding(new ScanFinding(
                        "Recognized official domain",
                        domainResult + " (" + url + ")",
                        FindingSeverity.INFORMATIONAL, SOURCE));
            } else if (domainResult.startsWith("Unknown Domain:")) {
                result.addFinding(new ScanFinding(
                        "Unrecognized domain",
                        domainResult,
                        FindingSeverity.LOW, SOURCE));
            }

            if (safeBrowsing != null) {
                String verdict = safeBrowsing.checkUrl(url);

                if (verdict.startsWith("Unsafe:")) {
                    result.addFinding(new ScanFinding(
                            "Known malicious link",
                            "Google Safe Browsing flagged " + url + " (" + verdict + ")",
                            FindingSeverity.CRITICAL, SOURCE));
                } else if (!verdict.startsWith("Safe:")) {
                    result.addFinding(new ScanFinding(
                            "Safe Browsing check failed",
                            verdict + " (" + url + ")",
                            FindingSeverity.INFORMATIONAL, SOURCE));
                }
            }
        }
    }

    // ---- helpers ----

    private String domainOf(Address[] addresses) {
        if (addresses == null || addresses.length == 0) {
            return null;
        }

        String raw = addresses[0] instanceof InternetAddress ia
                ? ia.getAddress()
                : addresses[0].toString();

        if (raw == null) {
            return null;
        }

        int at = raw.lastIndexOf('@');
        if (at < 0 || at == raw.length() - 1) {
            return null;
        }
        return raw.substring(at + 1).trim().toLowerCase(Locale.ROOT);
    }

    private String hostOf(String url) {
        try {
            String host = new URI(url).getHost();
            return host == null ? null : host.toLowerCase(Locale.ROOT);
        } catch (URISyntaxException e) {
            return null;
        }
    }

    private boolean sameSite(String a, String b) {
        return a.equals(b) || a.endsWith("." + b) || b.endsWith("." + a);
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