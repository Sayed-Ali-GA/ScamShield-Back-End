
package com.scamshield.service;

// Import the model classes used by the scan result.
import com.scamshield.model.ScanFinding;
import com.scamshield.model.RiskAssessment;

import java.util.ArrayList;
import java.util.List;

// Represents the complete result of a single scan.
public class ScanResult {

    // Identifies what kind of content was scanned.
    private final String scanType;

    // Stores all findings discovered during the scan.
    private final List<ScanFinding> findings;

    // Stores the final risk assessment.
    private RiskAssessment riskAssessment;

    // Indicates whether the scan completed successfully.
    private boolean successful;

    // Stores an error message if the scan fails.
    private String errorMessage;

    // Creates a new scan result.
    public ScanResult(String scanType) {

        this.scanType = scanType;

        // Start with an empty list of findings.
        this.findings = new ArrayList<>();

        // A new scan starts as unsuccessful until completed.
        this.successful = false;

        // No error exists when the scan is first created.
        this.errorMessage = null;
    }

    // Adds an individual finding to the scan result.
    public void addFinding(ScanFinding finding) {

        // Prevent null findings from entering the list.
        if (finding != null) {
            findings.add(finding);
        }
    }

    // Stores the risk assessment produced by RiskAnalyzer.
    public void setRiskAssessment(RiskAssessment riskAssessment) {
        this.riskAssessment = riskAssessment;
    }

    // Marks the scan as successfully completed.
    public void markSuccessful() {
        this.successful = true;
        this.errorMessage = null;
    }

    // Marks the scan as failed and records the reason.
    public void markFailed(String errorMessage) {
        this.successful = false;
        this.errorMessage = errorMessage;
    }

    // Returns the type of scan.
    public String getScanType() {
        return scanType;
    }

    // Returns all findings from the scan.
    public List<ScanFinding> getFindings() {
        return new ArrayList<>(findings);
    }

    // Returns the risk assessment.
    public RiskAssessment getRiskAssessment() {
        return riskAssessment;
    }

    // Returns whether the scan completed successfully.
    public boolean isSuccessful() {
        return successful;
    }

    // Returns the error message, if one exists.
    public String getErrorMessage() {
        return errorMessage;
    }
}
