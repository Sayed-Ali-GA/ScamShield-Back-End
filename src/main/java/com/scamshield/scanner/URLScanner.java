package com.scamshield.scanner;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.jsoup.Connection;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.scamshield.model.FindingSeverity;
import com.scamshield.model.RiskAnalyzer;
import com.scamshield.model.ScanFinding;
import com.scamshield.service.GoogleSafeBrowsingService;
import com.scamshield.service.ScanResult;

// Tools for checking URLs.
public class URLScanner {

    // Limits for downloading a page.
    private static final int PAGE_TIMEOUT_MS = 8000;
    private static final int MAX_PAGE_BYTES = 500_000;
    private static final int MAX_REDIRECTS = 4;
    private static final int MAX_PAGE_TEXT = 2500;

    // Create an HttpClient instance with a timeout of 5 seconds and follow redirects.
    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NORMAL)
            .build();

    // Google Safe Browsing service.
    private final GoogleSafeBrowsingService safeBrowsing = createSafeBrowsing();

    // AI scanner (null = no AI check in scanURL).
    private final AIScanner aiScanner;

    public URLScanner() {
        this(null);
    }

    public URLScanner(AIScanner aiScanner) {
        this.aiScanner = aiScanner;
    }

    // Create Google Safe Browsing service if the API key is available.
    private static GoogleSafeBrowsingService createSafeBrowsing() {
        try {
            return new GoogleSafeBrowsingService();
        } catch (IllegalStateException e) {
            System.err.println("Google Safe Browsing disabled: " + e.getMessage());
            return null;
        }
    }

    // Method 1
    // Method to test a URL and return its host if valid.
    public String testUrl(String url) {
        try {
            URI urlURI = new URI(cleanUrl(url));
            String host = urlURI.getHost();

            if (host == null) {
                return "Invalid URL";
            }

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(urlURI)
                    .timeout(Duration.ofSeconds(10))
                    .GET()
                    .build();

            long startTime = System.nanoTime();

            HttpResponse<Void> response = client.send(
                    request,
                    HttpResponse.BodyHandlers.discarding()
            );

            long endTime = System.nanoTime();
            long responseTime = (endTime - startTime) / 1_000_000;

            int statusCode = response.statusCode();

            String statusMessage = statusCode == 200 ? "OK" :
                    statusCode == 301 ? "Moved Permanently" :
                    statusCode == 302 ? "Found" :
                    statusCode == 403 ? "Forbidden" :
                    statusCode == 404 ? "Not Found" :
                    statusCode == 500 ? "Internal Server Error" :
                    statusCode == 503 ? "Service Unavailable" :
                    statusCode == 504 ? "Gateway Timeout" :
                    statusCode == 400 ? "Bad Request" :
                    statusCode == 401 ? "Unauthorized" :
                    statusCode == 405 ? "Method Not Allowed" :
                    "Other Response";

            System.out.println("HTTP Status: " + statusCode + " - " + statusMessage);
            System.out.println("Response Time: " + responseTime + " ms");

            return host;

        } catch (URISyntaxException ex) {
            return "Invalid URL: " + ex.getMessage();

        } catch (IOException ex) {
            return "Connection Error: " + ex.getMessage();

        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return "Request Interrupted: " + ex.getMessage();
        }
    }

    // Method 2
    // Method to test a domain name and return its corresponding IP address.
    public String testDomainIPAddress(String url) {
        try {
            URI urlURI = new URI(cleanUrl(url));
            String host = urlURI.getHost();

            if (host == null) {
                return "Invalid Domain";
            }

            InetAddress address = InetAddress.getByName(host);
            return address.getHostAddress();

        } catch (URISyntaxException ex) {
            return "Invalid URL: " + ex.getMessage();

        } catch (UnknownHostException ex) {
            return "DNS Lookup Failed: " + ex.getMessage();
        }
    }

    // Method 3
    // Method to test an IP address and determine if it is a localhost, private, or public IP address.
    public String testHosting(String ipAddress) {
        try {
            InetAddress address = InetAddress.getByName(ipAddress);

            if (address.isLoopbackAddress()) {
                return "Localhost: " + address.getHostAddress();

            } else if (address.isSiteLocalAddress()) {
                return "Private IP: " + address.getHostAddress();

            } else {
                return "Public IP: " + address.getHostAddress();
            }

        } catch (UnknownHostException ex) {
            return "Invalid IP Address: " + ex.getMessage();
        }
    }

    // Performs a complete URL scan and calculates its risk.
    public ScanResult scanURL(String url) {

        ScanResult result = new ScanResult("URL");

        if (url == null || url.isBlank()) {
            result.markFailed("URL is empty.");
            return result;
        }

        // Add HTTPS if the URL has no protocol.
        String scannedUrl = cleanUrl(url);

        // Check the URL protocol.
        String protocolResult = testHttpProtocol(scannedUrl);

        if (protocolResult.equals("HTTP - Not Secure")) {

            result.addFinding(new ScanFinding(
                    "Insecure HTTP connection",
                    "The URL uses HTTP instead of HTTPS: " + scannedUrl,
                    FindingSeverity.LOW,
                    "URLScanner"
            ));

        } else if (protocolResult.equals("HTTPS - Secure")) {

            result.addFinding(new ScanFinding(
                    "HTTPS protocol detected",
                    "The URL uses HTTPS. This does not guarantee that the website is trustworthy: " + scannedUrl,
                    FindingSeverity.INFORMATIONAL,
                    "URLScanner"
            ));

        } else {

            result.addFinding(new ScanFinding(
                    "Unsupported URL protocol",
                    protocolResult,
                    FindingSeverity.MEDIUM,
                    "URLScanner"
            ));
        }

        // Check whether the domain is recognized.
        String domainResult = testOfficialDomain(scannedUrl);

        if (domainResult.startsWith("Official Domain:")) {

            result.addFinding(new ScanFinding(
                    "Recognized official domain",
                    domainResult,
                    FindingSeverity.INFORMATIONAL,
                    "URLScanner"
            ));

        } else if (domainResult.startsWith("Unknown Domain:")) {

            result.addFinding(new ScanFinding(
                    "Unrecognized domain",
                    domainResult,
                    FindingSeverity.LOW,
                    "URLScanner"
            ));

        } else {

            result.addFinding(new ScanFinding(
                    "Domain verification unavailable",
                    domainResult,
                    FindingSeverity.INFORMATIONAL,
                    "URLScanner"
            ));
        }

        // Check the URL using Google Safe Browsing.
        if (safeBrowsing == null) {

            result.addFinding(new ScanFinding(
                    "Safe Browsing unavailable",
                    "Google Safe Browsing could not be initialized.",
                    FindingSeverity.INFORMATIONAL,
                    "URLScanner"
            ));

        } else {

            String verdict = safeBrowsing.checkUrl(scannedUrl);

            if (verdict.startsWith("Unsafe:")) {

                result.addFinding(new ScanFinding(
                        "Known malicious link",
                        "Google Safe Browsing flagged this URL: " + scannedUrl + " (" + verdict + ")",
                        FindingSeverity.CRITICAL,
                        "URLScanner"
                ));

            } else if (verdict.startsWith("Safe:")) {

                result.addFinding(new ScanFinding(
                        "No known threats detected",
                        "Google Safe Browsing did not detect known threats.",
                        FindingSeverity.INFORMATIONAL,
                        "URLScanner"
                ));

            } else {

                result.addFinding(new ScanFinding(
                        "Safe Browsing check failed",
                        verdict,
                        FindingSeverity.INFORMATIONAL,
                        "URLScanner"
                ));
            }
        }

        // AI check of the page behind an unknown domain.
        // analyzeLinks skips links that Safe Browsing already flagged.
        if (aiScanner != null && domainResult.startsWith("Unknown Domain:")) {
            aiScanner.analyzeLinks(List.of(scannedUrl), result.getFindings())
                    .forEach(result::addFinding);
        }

        // Calculate the final risk score.
        RiskAnalyzer riskAnalyzer = new RiskAnalyzer();

        result.setRiskAssessment(
                riskAnalyzer.analyze(result.getFindings())
        );

        result.markSuccessful();

        return result;
    }

    // Method 4
    // Method to test the HTTP protocol of a URL.
    public String testHttpProtocol(String url) {
        try {
            URI urlURI = new URI(url.trim());
            String protocol = urlURI.getScheme();

            if ("https".equalsIgnoreCase(protocol)) {
                return "HTTPS - Secure";

            } else if ("http".equalsIgnoreCase(protocol)) {
                return "HTTP - Not Secure";

            } else {
                return "Unsupported Protocol";
            }

        } catch (URISyntaxException ex) {
            return "Invalid URL: " + ex.getMessage();
        }
    }

    // Method 5
    // Method to check if a URL belongs to an official domain.
    public String testOfficialDomain(String url) {
        try {
            // Step 1: Parse the URL.
            URI urlURI = new URI(cleanUrl(url));

            // Step 2: Check the URL protocol.
            String protocol = urlURI.getScheme();
            if (protocol == null) return "Invalid URL: Missing protocol";
            if (!protocol.equalsIgnoreCase("http") && !protocol.equalsIgnoreCase("https"))
                return "Invalid URL: Unsupported protocol: " + protocol;

            // Step 3: Extract the hostname.
            String host = urlURI.getHost();
            if (host == null || host.isBlank()) return "Invalid URL: Unable to extract the domain name";
            host = host.toLowerCase(java.util.Locale.ROOT);
            if (host.endsWith(".")) host = host.substring(0, host.length() - 1);

            // Step 4: Load the official domains JSON file.
            InputStream input = getClass().getClassLoader().getResourceAsStream("official-domains.json");
            if (input == null) return "File Error: official-domains.json was not found";

            try (InputStreamReader reader = new InputStreamReader(input, StandardCharsets.UTF_8)) {

                // Step 5: Read and parse JSON.
                JsonObject root = JsonParser.parseReader(reader).getAsJsonObject();
                JsonArray companies = root.getAsJsonArray("domains");
                if (companies == null) return "JSON Error: Missing 'domains' array";

                // Step 6: Search for the domain.
                for (int i = 0; i < companies.size(); i++) {
                    JsonObject company = companies.get(i).getAsJsonObject();
                    String companyName = company.get("name").getAsString();
                    JsonArray officialDomains = company.getAsJsonArray("domains");

                    for (int j = 0; j < officialDomains.size(); j++) {
                        String domain = officialDomains.get(j).getAsString().toLowerCase(java.util.Locale.ROOT);

                        if (host.equals(domain) || host.endsWith("." + domain))
                            return "Official Domain: " + companyName;
                    }
                }
            }

            // Step 7: Domain was not found.
            return "Unknown Domain: " + host + " is not registered in the official domains list";

        } catch (URISyntaxException ex) {
            return "Invalid URL Syntax: " + ex.getMessage();

        } catch (IOException ex) {
            return "File Reading Error: " + ex.getMessage();

        } catch (com.google.gson.JsonParseException ex) {
            return "JSON Parsing Error: " + ex.getMessage();

        } catch (IllegalStateException ex) {
            return "JSON Structure Error: " + ex.getMessage();
        }
    }

    // Method 6
    // Downloads the HTML of a link and summarizes it for the AI.
    // JavaScript is never executed.
    public String extractHtml(String url) throws IOException {
        URI current = URI.create(cleanUrl(url));

        // Redirects are followed by hand so every destination is checked.
        for (int i = 0; i <= MAX_REDIRECTS; i++) {
            ensurePublic(current);

            Connection.Response response = Jsoup.connect(current.toString())
                    .userAgent("Mozilla/5.0 (compatible; ScamShield/1.0)")
                    .timeout(PAGE_TIMEOUT_MS)
                    .maxBodySize(MAX_PAGE_BYTES)
                    .followRedirects(false)
                    .ignoreHttpErrors(true)
                    .execute();

            int status = response.statusCode();
            String location = response.header("Location");

            if (status >= 300 && status < 400 && location != null) {
                current = current.resolve(location.trim());
                continue;
            }

            if (status != 200) {
                throw new IOException("HTTP " + status);
            }

            return summarizePage(url, current, response.parse());
        }

        throw new IOException("Too many redirects");
    }

    // SSRF protection: never let a scanned link reach our own machine or network.
    private void ensurePublic(URI uri) throws IOException {
        String scheme = uri.getScheme();
        String host = uri.getHost();
        int port = uri.getPort();

        if (host == null || scheme == null
                || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))
                || !(port == -1 || port == 80 || port == 443)) {
            throw new IOException("Address not allowed");
        }

        for (InetAddress address : InetAddress.getAllByName(host)) {
            byte[] b = address.getAddress();

            boolean uniqueLocalV6 = address instanceof Inet6Address
                    && (b[0] & 0xfe) == 0xfc;
            boolean sharedV4 = b.length == 4
                    && (b[0] & 0xff) == 100 && (b[1] & 0xc0) == 64;

            if (address.isLoopbackAddress() || address.isAnyLocalAddress()
                    || address.isLinkLocalAddress() || address.isSiteLocalAddress()
                    || address.isMulticastAddress() || uniqueLocalV6 || sharedV4) {
                throw new IOException("Private address blocked");
            }
        }
    }

    // Important signals come first so they survive the length limit.
    private String summarizePage(String originalUrl, URI finalUrl, Document page) {
        StringBuilder out = new StringBuilder();

        out.append("Original URL: ").append(shorten(originalUrl, 200)).append('\n');
        out.append("Final URL: ").append(shorten(finalUrl.toString(), 200)).append('\n');
        out.append("Page title: ").append(shorten(page.title(), 150)).append('\n');
        out.append("Password fields: ")
           .append(page.select("input[type=password]").size()).append('\n');

        int forms = 0;
        for (Element form : page.select("form")) {
            if (++forms > 3) {
                break;
            }
            Set<String> fields = new LinkedHashSet<>();
            for (Element input : form.select("input:not([type=hidden]), select, textarea")) {
                fields.add(input.attr("type") + ":" + input.attr("name"));
            }
            out.append("Form sends to: ").append(shorten(form.attr("action"), 150))
               .append(" | fields: ").append(shorten(fields.toString(), 200)).append('\n');
        }

        for (Element meta : page.select("meta[http-equiv=refresh]")) {
            out.append("Auto redirect: ")
               .append(shorten(meta.attr("content"), 150)).append('\n');
        }

        String text = page.body() == null ? "" : page.body().text();
        out.append("Visible text: ").append(shorten(text, MAX_PAGE_TEXT));

        return out.toString();
    }

    private static String shorten(String value, int max) {
        return value.length() <= max ? value : value.substring(0, max);
    }

    // Clean a URL before scanning.
    private String cleanUrl(String url) {
        if (url == null || url.isBlank()) return "";

        String cleanedUrl = url.trim();

        while (!cleanedUrl.isEmpty()
                && "،؟؛.,!?;:)]}\"'".indexOf(cleanedUrl.charAt(cleanedUrl.length() - 1)) >= 0) {
            cleanedUrl = cleanedUrl.substring(0, cleanedUrl.length() - 1);
        }

        if (!cleanedUrl.matches("(?i)^https?://.*")) {
            cleanedUrl = "https://" + cleanedUrl;
        }

        return cleanedUrl;
    }
}