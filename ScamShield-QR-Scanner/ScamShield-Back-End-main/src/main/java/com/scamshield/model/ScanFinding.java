
package com.scamshield.model;

// Represents one individual finding discovered by a scanner.
public class ScanFinding {

    // A short name describing what was discovered.
    private String title;

    // A more detailed explanation of the finding.
    private String description;

    // The severity assigned to this finding.
    private FindingSeverity severity;

    // The scanner that discovered this finding.
    private String source;

    // Creates a new finding with all its required information.
    public ScanFinding(String title, String description,
                       FindingSeverity severity, String source) {

        this.title = title;
        this.description = description;
        this.severity = severity;
        this.source = source;
    }

    // Returns the finding's title.
    public String getTitle() {
        return title;
    }

    // Returns the finding's description.
    public String getDescription() {
        return description;
    }

    // Returns the finding's severity.
    public FindingSeverity getSeverity() {
        return severity;
    }

    // Returns the name of the scanner that found it.
    public String getSource() {
        return source;
    }
}
