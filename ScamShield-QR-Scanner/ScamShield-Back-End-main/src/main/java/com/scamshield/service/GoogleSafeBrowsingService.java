
package com.scamshield.service;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;

import io.github.cdimascio.dotenv.Dotenv;
public class GoogleSafeBrowsingService {

    private final String apiKey;
    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .build();

    // Load Google Safe Browsing API Key
    public GoogleSafeBrowsingService() {

        Dotenv dotenv = Dotenv.configure()
                .ignoreIfMissing()
                .load();

        apiKey = dotenv.get(
                "GOOGLE_SAFE_BROWSING_API_KEY",
                System.getenv("GOOGLE_SAFE_BROWSING_API_KEY")
        );

        if (apiKey == null || apiKey.isBlank()) {
            throw new IllegalStateException(
                    "Google Safe Browsing API Key is missing"
            );
        }
    }

    // Check URL using Google Safe Browsing
    public String checkUrl(String url) {
        try {

            String encodedUrl = URLEncoder.encode(
                url, StandardCharsets.UTF_8
            );

            String encodedKey = URLEncoder.encode(
                apiKey, StandardCharsets.UTF_8
            );

            String apiUrl =
                "https://safebrowsing.googleapis.com/v5/urls:search"
                + "?key=" + encodedKey
                + "&urls=" + encodedUrl
                + "&alt=json";  

            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(apiUrl))
                .timeout(Duration.ofSeconds(15))
                .GET()
                .build();

            HttpResponse<String> response = client.send(
                request,
                HttpResponse.BodyHandlers.ofString()
            );

            if (response.statusCode() != 200) {
                return "API Error: HTTP " + response.statusCode();
            }

            JsonObject json = JsonParser.parseString(
                response.body()
            ).getAsJsonObject();

            JsonArray threats = json.getAsJsonArray("threats");

            if (threats == null || threats.isEmpty()) {
                return "Safe: No known threats found";
            }

           JsonObject threat = threats.get(0).getAsJsonObject();
            JsonArray threatTypes =
                threat.getAsJsonArray("threatTypes");

            return "Unsafe: " + threatTypes;

        } catch (IOException e) {

            return "Connection Error: " + e.getMessage();

        } catch (InterruptedException e) {

            Thread.currentThread().interrupt();
            return "Request Interrupted";

        } catch (JsonSyntaxException ex) {

            return "Error: " + ex.getMessage();
        }
    }
}
