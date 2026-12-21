
// This class scans URLs (Links).
package com.scamshield.scanner;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

public class URLScanner {

    // Create an HttpClient instance with a timeout of 5 seconds and follow redirects
    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NORMAL)
            .build();

    // Clean a URL before processing it
    private String cleanUrl(String url) {
        if (url == null || url.isBlank()) {
            return "";
        }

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

    // Method 1
    // Method to test a URL and return the host if valid, or an error message if invalid
    public String testUrl(String url) {
        try {
            URI urlURI = new URI(cleanUrl(url));
            String host = urlURI.getHost();

            // Test if the host is null, which indicates an invalid URL
            if (host == null) {
                return "Invalid URL";
            }

            // Create an HTTP request to test the URL
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(urlURI)
                    .timeout(Duration.ofSeconds(10))
                    .GET()
                    .build();

            long startTime = System.nanoTime();
            HttpResponse<Void> response = client.send(
                    request, HttpResponse.BodyHandlers.discarding());

            long endTime = System.nanoTime();
            long responseTime = (endTime - startTime) / 1_000_000;

            // Get the HTTP status code and corresponding message
            int statusCode = response.statusCode();
            String statusMessage = response.statusCode() == 200 ? "OK" :
                    response.statusCode() == 301 ? "Moved Permanently" :
                    response.statusCode() == 302 ? "Found" :
                    response.statusCode() == 403 ? "Forbidden" :
                    response.statusCode() == 404 ? "Not Found" :
                    response.statusCode() == 500 ? "Internal Server Error" :
                    response.statusCode() == 503 ? "Service Unavailable" :
                    response.statusCode() == 504 ? "Gateway Timeout" :
                    response.statusCode() == 400 ? "Bad Request" :
                    response.statusCode() == 401 ? "Unauthorized" :
                    response.statusCode() == 405 ? "Method Not Allowed" :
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
    // Method to test a domain name and return its corresponding IP address, or an error message if invalid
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
    // Method to test an IP address and determine if it is a localhost, private, or public IP address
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

    // Method 4
    // Method to test the Http protocol of a URL and return whether it is secure (HTTPS) or not (HTTP)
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
    // Method to check if a URL belongs to an official domain
    public String testOfficialDomain(String url) {
        try {
            // Step 1: Parse the URL
            URI urlURI = new URI(cleanUrl(url));

            // Step 2: Check the URL protocol
            String protocol = urlURI.getScheme();
            if (protocol == null) return "Invalid URL: Missing protocol";
            if (!protocol.equalsIgnoreCase("http") && !protocol.equalsIgnoreCase("https"))
                return "Invalid URL: Unsupported protocol: " + protocol;

            // Step 3: Extract the hostname
            String host = urlURI.getHost();
            if (host == null || host.isBlank()) return "Invalid URL: Unable to extract the domain name";
            host = host.toLowerCase(java.util.Locale.ROOT);
            if (host.endsWith(".")) host = host.substring(0, host.length() - 1);

            // Step 4: Load the official domains JSON file
            InputStream input = getClass().getClassLoader().getResourceAsStream("official-domains.json");
            if (input == null) return "File Error: official-domains.json was not found";

            try (InputStreamReader reader = new InputStreamReader(input, StandardCharsets.UTF_8)) {
                // Step 5: Read and parse JSON
                JsonObject root = JsonParser.parseReader(reader).getAsJsonObject();
                JsonArray companies = root.getAsJsonArray("domains");
                if (companies == null) return "JSON Error: Missing 'domains' array";

                // Step 6: Search for the domain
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

            // Step 7: Domain was not found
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
}
