
package com.scamshield.scanner;

// Tools for finding URLs inside SMS messages.
import java.util.regex.Matcher;
import java.util.regex.Pattern;

// Import the classes needed for our scanning architecture.
import com.scamshield.model.ScanFinding;
import com.scamshield.model.FindingSeverity;
import com.scamshield.model.RiskAnalyzer;
import com.scamshield.model.RiskAssessment;
import com.scamshield.service.ScanResult;

public class SMSScanner {

    // Reuse the URLScanner that already exists in our project.
    private final URLScanner urlScanner = new URLScanner();

    // Reuse the central risk analyzer.
    private final RiskAnalyzer riskAnalyzer = new RiskAnalyzer();

    // Pattern used to find HTTP and HTTPS links inside text.
    private final Pattern urlPattern =
            Pattern.compile("(https?://[^\\s<>\"']+)");

    // Main method: receives an SMS and returns its complete scan result.
    public ScanResult scanSMS(String message) {

        // Create a result specifically for this SMS scan.
        ScanResult result = new ScanResult("SMS");

        // Check whether the SMS is empty or null.
        if (message == null || message.isBlank()) {

            // Record why the scan could not be completed.
            result.markFailed("SMS message is empty.");

            // Return the failed scan result.
            return result;
        }

        // Matcher searches the SMS for URLs matching our pattern.
        Matcher matcher = urlPattern.matcher(message);

        // Keep track of how many URLs were discovered.
        int urlCount = 0;

        // Continue searching while another URL is found.
        while (matcher.find()) {

            // Get the URL that was discovered.
            String url = matcher.group();

            // Remove common punctuation that may follow a link in a message.
            url = url.replaceAll("[.,!?;:]+$", "");

            // Count this discovered URL.
            urlCount++;

            // Check the URL's protocol.
            String protocolResult =
                    urlScanner.testHttpProtocol(url);

            // Check whether the URL belongs to a known official domain.
            String domainResult =
                    urlScanner.testOfficialDomain(url);

            // Check whether the URL uses HTTP instead of HTTPS.
            if (protocolResult.equals("HTTP - Not Secure")) {

                // Record the insecure protocol as a LOW severity finding.
                result.addFinding(new ScanFinding(
                        "Insecure HTTP connection",
                        "The URL uses HTTP instead of HTTPS: " + url,
                        FindingSeverity.LOW,
                        "SMSScanner"
                ));

            } else if (protocolResult.equals("HTTPS - Secure")) {

                // Record HTTPS as informational, not proof that the URL is safe.
                result.addFinding(new ScanFinding(
                        "HTTPS protocol detected",
                        "The URL uses HTTPS. This encrypts the connection but does not prove the website is trustworthy: " + url,
                        FindingSeverity.INFORMATIONAL,
                        "SMSScanner"
                ));
            }

            // Check the result returned by the official domain checker.
            if (domainResult.startsWith("Official Domain:")) {

                // Record that the domain appears in our official domain list.
                result.addFinding(new ScanFinding(
                        "Recognized official domain",
                        domainResult + " (" + url + ")",
                        FindingSeverity.INFORMATIONAL,
                        "SMSScanner"
                ));

            } else if (domainResult.startsWith("Unknown Domain:")) {

                // An unknown domain is worth checking, but is not proof of fraud.
                result.addFinding(new ScanFinding(
                        "Unrecognized domain",
                        domainResult,
                        FindingSeverity.LOW,
                        "SMSScanner"
                ));
            }
        }

        // Record when the message contains no URLs.
        if (urlCount == 0) {

            result.addFinding(new ScanFinding(
                    "No URLs found",
                    "No HTTP or HTTPS links were detected in the SMS.",
                    FindingSeverity.INFORMATIONAL,
                    "SMSScanner"
            ));
        }

        // Analyze all findings collected during the scan.
        RiskAssessment assessment =
                riskAnalyzer.analyze(result.getFindings());

        // Attach the assessment to the scan result.
        result.setRiskAssessment(assessment);

        // Mark the scan as successfully completed.
        result.markSuccessful();

        // Return the complete scan result.
        return result;
    }
}
