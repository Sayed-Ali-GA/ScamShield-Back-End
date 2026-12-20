
package com.scamshield.model;

// Allows us to work with a collection of findings.
import java.util.List;

// Used to count how many findings belong to each severity.
import java.util.EnumMap;
import java.util.Map;

// Analyzes findings and produces an overall risk assessment.
public class RiskAnalyzer {

    // Assigns a point value to each finding severity.
    // Keeping these values here makes the scoring system easy to adjust.
    private int getPoints(FindingSeverity severity) {

        switch (severity) {

            case INFORMATIONAL:
                return 0;

            case LOW:
                return 5;

            case MEDIUM:
                return 15;

            case HIGH:
                return 30;

            case CRITICAL:
                return 50;

            default:
                return 0;
        }
    }

    // Receives all findings and calculates the overall risk assessment.
    public RiskAssessment analyze(List<ScanFinding> findings) {

        // Handle a missing or empty list of findings.
        if (findings == null || findings.isEmpty()) {
            return new RiskAssessment(
                    0,
                    RiskLevel.LOW,
                    "No findings were provided for analysis."
            );
        }

        // Stores the number of findings at each severity level.
        Map<FindingSeverity, Integer> severityCounts =
                new EnumMap<>(FindingSeverity.class);

        // Start the score at zero.
        int score = 0;

        // Examine every finding in the list.
        for (ScanFinding finding : findings) {

            // Ignore null entries rather than causing a crash.
            if (finding == null || finding.getSeverity() == null) {
                continue;
            }

            // Get the severity of the current finding.
            FindingSeverity severity = finding.getSeverity();

            // Add the appropriate points to the total score.
            score += getPoints(severity);

            // Count how many findings have this severity.
            severityCounts.merge(severity, 1, Integer::sum);
        }

        // Prevent the final score from exceeding 100.
        score = Math.min(score, 100);

        // Determine the overall risk level using the final score.
        RiskLevel riskLevel;

        if (score >= 80) {
            riskLevel = RiskLevel.CRITICAL;
        } else if (score >= 50) {
            riskLevel = RiskLevel.HIGH;
        } else if (score >= 20) {
            riskLevel = RiskLevel.MEDIUM;
        } else {
            riskLevel = RiskLevel.LOW;
        }

        // Build an explanation showing how many findings were discovered.
        String explanation = "Risk assessment based on "
                + findings.size() + " submitted findings. ";

        // Add the severity breakdown to the explanation.
        for (FindingSeverity severity : FindingSeverity.values()) {

            // Get the number of findings for this severity.
            int count = severityCounts.getOrDefault(severity, 0);

            // Only include severity levels that actually occurred.
            if (count > 0) {
                explanation += count + " " + severity + " finding(s). ";
            }
        }

        // Return the completed assessment.
        return new RiskAssessment(score, riskLevel, explanation);
    }
}
