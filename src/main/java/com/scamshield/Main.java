
package com.scamshield;

// Import the scanner and result classes.
import com.scamshield.scanner.SMSScanner;
import com.scamshield.service.ScanResult;
import com.scamshield.model.ScanFinding;
import com.scamshield.model.RiskAssessment;

public class Main {

    public static void main(String[] args) {

        // Create an SMS scanner.
        SMSScanner scanner = new SMSScanner();

        // Provide a sample SMS for testing.
        String message =
                "Your account needs verification. Visit https://example.com";

        // Scan the SMS and receive the result.
        ScanResult result = scanner.scanSMS(message);

        // Display the overall scan information.
        System.out.println("===== SMS SCAN REPORT =====");

        System.out.println("Scan Type: " + result.getScanType());
        System.out.println("Successful: " + result.isSuccessful());

        // Display the risk assessment if one exists.
        RiskAssessment assessment = result.getRiskAssessment();

        if (assessment != null) {
            System.out.println("Risk Score: " + assessment.getScore());
            System.out.println("Risk Level: " + assessment.getRiskLevel());
            System.out.println("Explanation: " + assessment.getExplanation());
        }

        // Display every finding.
        System.out.println("\n===== FINDINGS =====");

        for (ScanFinding finding : result.getFindings()) {

            System.out.println("Title: " + finding.getTitle());
            System.out.println("Severity: " + finding.getSeverity());
            System.out.println("Description: " + finding.getDescription());
            System.out.println("Source: " + finding.getSource());

            System.out.println("----------------------");
        }
    }
}
