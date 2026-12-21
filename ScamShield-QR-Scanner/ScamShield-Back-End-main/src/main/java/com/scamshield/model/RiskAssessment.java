
package com.scamshield.model;

// Stores the final outcome of the risk analysis.
public class RiskAssessment {

    // The calculated risk score, between 0 and 100.
    private final int score;

    // The overall risk category.
    private final RiskLevel riskLevel;

    // A short explanation of the assessment.
    private final String explanation;

    // Creates an assessment using the results calculated by RiskAnalyzer.
    public RiskAssessment(int score, RiskLevel riskLevel, String explanation) {

        this.score = score;
        this.riskLevel = riskLevel;
        this.explanation = explanation;
    }

    // Returns the calculated risk score.
    public int getScore() {
        return score;
    }

    // Returns the overall risk category.
    public RiskLevel getRiskLevel() {
        return riskLevel;
    }

    // Returns the explanation behind the assessment.
    public String getExplanation() {
        return explanation;
    }
}
