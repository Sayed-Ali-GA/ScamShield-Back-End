package com.scamshield.scanner;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.scamshield.model.FindingSeverity;
import com.scamshield.model.RiskAnalyzer;
import com.scamshield.model.RiskAssessment;
import com.scamshield.model.ScanFinding;
import com.scamshield.service.GoogleSafeBrowsingService;
import com.scamshield.service.ScanResult;

public class SMSScanner {

    // Reuse the URLScanner that already exists in our project.
    private final URLScanner urlScanner = new URLScanner();

    // Reuse the central risk analyzer.
    private final RiskAnalyzer riskAnalyzer = new RiskAnalyzer();

    // AI scanner for the wording and the links (shared instance).
    private final AIScanner aiScanner;

    public SMSScanner() {
        this(new AIScanner());
    }

    public SMSScanner(AIScanner aiScanner) {
        this.aiScanner = aiScanner;
    }

    // Pattern used to find links inside text.
    private final Pattern urlPattern =
        Pattern.compile("(?i)\\b(?:https?://)?(?:www\\.)?[a-z0-9-]+(?:\\.[a-z0-9-]+)+(?:/[^\\s<>\"']*)?");

    // Receives an SMS and returns its complete scan result.
    public ScanResult scanSMS(String message) {

        ScanResult result = new ScanResult("SMS");

        if (message == null || message.isBlank()) {
            result.markFailed("SMS message is empty.");
            return result;
        }

        Matcher matcher = urlPattern.matcher(message);
        int urlCount = 0;

        // Unknown links are later checked by the AI.
        List<String> unknownUrls = new ArrayList<>();

        while (matcher.find()) {

            // Remove punctuation that may follow a link.
            String url = matcher.group().replaceAll("[،؟؛.,!?;:]+$", "");

            if (!url.matches("(?i)^https?://.*")) {
                url = "https://" + url;
            }

            urlCount++;

            GoogleSafeBrowsingService.addCheck(result, url, "SMSScanner");

            String protocolResult = urlScanner.testHttpProtocol(url);
            String domainResult = urlScanner.testOfficialDomain(url);

            if (protocolResult.equals("HTTP - Not Secure")) {
                result.addFinding(new ScanFinding(
                        "Insecure HTTP connection",
                        "The URL uses HTTP instead of HTTPS: " + url,
                        FindingSeverity.LOW,
                        "SMSScanner"));

            } else if (protocolResult.equals("HTTPS - Secure")) {
                result.addFinding(new ScanFinding(
                        "HTTPS protocol detected",
                        "The URL uses HTTPS. This encrypts the connection but does not prove the website is trustworthy: " + url,
                        FindingSeverity.INFORMATIONAL,
                        "SMSScanner"));
            }

            if (domainResult.startsWith("Official Domain:")) {
                result.addFinding(new ScanFinding(
                        "Recognized official domain",
                        domainResult + " (" + url + ")",
                        FindingSeverity.INFORMATIONAL,
                        "SMSScanner"));

            } else if (domainResult.startsWith("Unknown Domain:")) {
                unknownUrls.add(url);
                result.addFinding(new ScanFinding(
                        "Unrecognized domain",
                        domainResult,
                        FindingSeverity.LOW,
                        "SMSScanner"));
            }
        }

        if (urlCount == 0) {
            result.addFinding(new ScanFinding(
                    "No URLs found",
                    "No HTTP or HTTPS links were detected in the SMS.",
                    FindingSeverity.INFORMATIONAL,
                    "SMSScanner"));
        }

        // AI analysis of the wording.
        aiScanner.analyze(message).forEach(result::addFinding);

        // AI analysis of the pages behind unknown links.
        aiScanner.analyzeLinks(unknownUrls, result.getFindings())
                .forEach(result::addFinding);

        RiskAssessment assessment = riskAnalyzer.analyze(result.getFindings());
        result.setRiskAssessment(assessment);
        result.markSuccessful();

        return result;
    }
}