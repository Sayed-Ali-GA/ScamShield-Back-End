package com.scamshield.model;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;

// Analyzes findings and produces an overall risk assessment.
public class RiskAnalyzer {

    // The AI alone can reach HIGH, but never CRITICAL.
    private static final int MAX_AI_POINTS = 60;

    // Many weak signals must not add up to a high risk.
    private static final int MAX_LOW_POINTS = 15;

    // A confirmed threat guarantees at least this score.
    private static final int CONFIRMED_THREAT_SCORE = 80;

    // A link the AI judged to be a scam guarantees at least HIGH.
    private static final int AI_SCAM_SCORE = 60;

    private static final String AI_SOURCE = "AIScanner";
    private static final String AI_SCAM_TITLE = "Link: Verdict: Scam";

    private int getPoints(FindingSeverity severity) {
        return switch (severity) {
            case INFORMATIONAL -> 0;
            case LOW -> 5;
            case MEDIUM -> 15;
            case HIGH -> 30;
            case CRITICAL -> 50;
        };
    }

    public RiskAssessment analyze(List<ScanFinding> findings) {

        if (findings == null || findings.isEmpty()) {
            return new RiskAssessment(0, RiskLevel.LOW,
                    "No findings were provided for analysis.");
        }

        Map<FindingSeverity, Integer> severityCounts =
                new EnumMap<>(FindingSeverity.class);

        int score = 0;
        int aiPoints = 0;
        int lowPoints = 0;
        boolean confirmedThreat = false;
        boolean aiScam = false;

        for (ScanFinding finding : findings) {

            if (finding == null || finding.getSeverity() == null) {
                continue;
            }

            FindingSeverity severity = finding.getSeverity();
            int points = getPoints(severity);
            severityCounts.merge(severity, 1, Integer::sum);

            if (AI_SOURCE.equals(finding.getSource())) {
                aiPoints += points;
                aiScam |= AI_SCAM_TITLE.equals(finding.getTitle());
                continue;
            }

            if (severity == FindingSeverity.LOW) {
                lowPoints += points;
                continue;
            }

            if (severity == FindingSeverity.CRITICAL) {
                confirmedThreat = true;
            }

            score += points;
        }

        score += Math.min(aiPoints, MAX_AI_POINTS);
        score += Math.min(lowPoints, MAX_LOW_POINTS);

        if (aiScam) {
            score = Math.max(score, AI_SCAM_SCORE);
        }

        if (confirmedThreat) {
            score = Math.max(score, CONFIRMED_THREAT_SCORE);
        }

        score = Math.min(score, 100);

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

        String explanation = "Risk assessment based on "
                + findings.size() + " submitted findings. ";

        for (FindingSeverity severity : FindingSeverity.values()) {
            int count = severityCounts.getOrDefault(severity, 0);
            if (count > 0) {
                explanation += count + " " + severity + " finding(s). ";
            }
        }

        return new RiskAssessment(score, riskLevel, explanation);
    }
}