package com.scamshield.model;

// Allows us to work with a collection of findings.
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

// Analyzes findings and produces an overall risk assessment.
public class RiskAnalyzer {

    // The AI alone can reach HIGH, but never CRITICAL (it needs support from other checks).
    private static final int MAX_AI_POINTS = 60;

    // Many weak signals (e.g. several unknown domains) must not add up to a high risk.
    private static final int MAX_LOW_POINTS = 15;

    // A confirmed threat (e.g. Google Safe Browsing) guarantees at least this score.
    private static final int CONFIRMED_THREAT_SCORE = 80;

    private static final String AI_SOURCE = "AIScanner";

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

        // Points from rule-based checks (everything except AI and LOW findings).
        int score = 0;

        // Points are collected separately so each group can be capped.
        int aiPoints = 0;
        int lowPoints = 0;

        // True when a non-AI scanner reported a CRITICAL finding.
        boolean confirmedThreat = false;

        // Examine every finding in the list.
        for (ScanFinding finding : findings) {

            // Ignore null entries rather than causing a crash.
            if (finding == null || finding.getSeverity() == null) {
                continue;
            }

            FindingSeverity severity = finding.getSeverity();
            int points = getPoints(severity);

            // Count how many findings have this severity.
            severityCounts.merge(severity, 1, Integer::sum);

            // AI findings are capped as a group.
            if (AI_SOURCE.equals(finding.getSource())) {
                aiPoints += points;
                continue;
            }

            // Weak signals are capped as a group.
            if (severity == FindingSeverity.LOW) {
                lowPoints += points;
                continue;
            }

            // A CRITICAL finding from a rule-based scanner is considered confirmed.
            if (severity == FindingSeverity.CRITICAL) {
                confirmedThreat = true;
            }

            score += points;
        }

        score += Math.min(aiPoints, MAX_AI_POINTS);
        score += Math.min(lowPoints, MAX_LOW_POINTS);

        if (confirmedThreat) {
            score = Math.max(score, CONFIRMED_THREAT_SCORE);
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