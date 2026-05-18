package com.demo.phishing.attacks.service;

import org.springframework.stereotype.Service;

import java.net.URI;
import java.util.regex.Pattern;

@Service
public class DetectFakeLinkService {

    private static final Pattern IP_HOST          = Pattern.compile("^(\\d{1,3}\\.){3}\\d{1,3}$");
    private static final Pattern SHORTENER_HOST   = Pattern.compile("(?i)^(bit\\.ly|tinyurl\\.com|t\\.co|goo\\.gl|ow\\.ly|is\\.gd|rb\\.gy|cutt\\.ly)$");
    private static final Pattern MANY_SUBDOMAINS  = Pattern.compile("(\\w+\\.){4,}");
    private static final Pattern PHISHING_WORDS   = Pattern.compile("(?i)(verify|update|secure|password|signin|login|account|bank|billing|confirm|suspend|unlock|alert|support)");
    private static final Pattern SUSPICIOUS_CHARS = Pattern.compile("[%@]{3,}|(%[0-9a-fA-F]{2}){3,}");

    public String checkUrl(String raw) {
        if (raw == null || raw.isBlank()) return "Invalid: empty URL";

        String normalized = raw.trim();
        if (!normalized.startsWith("http://") && !normalized.startsWith("https://")) {
            normalized = "https://" + normalized;
        }

        URI uri;
        try {
            uri = new URI(normalized);
        } catch (Exception e) {
            return "Invalid: malformed URL";
        }

        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase();
        String host   = uri.getHost()   == null ? "" : uri.getHost().toLowerCase();
        String path   = uri.getPath()   == null ? "" : uri.getPath();
        String query  = uri.getQuery()  == null ? "" : uri.getQuery();

        int score = 0;
        StringBuilder reasons = new StringBuilder();

        // 1. No HTTPS
        if ("http".equals(scheme)) {
            score += 2;
            reasons.append("No HTTPS; ");
        }

        // 2. IP address
        if (IP_HOST.matcher(host).matches()) {
            score += 5;
            reasons.append("Uses IP address; ");
        }

        // 3. URL shortener
        if (SHORTENER_HOST.matcher(host).matches()) {
            score += 3;
            reasons.append("URL shortener; ");
        }

        // 4. Too many subdomains
        if (MANY_SUBDOMAINS.matcher(host + ".").find()) {
            score += 2;
            reasons.append("Too many subdomains; ");
        }

        // 5. Phishing keywords in registrable domain
        //    "netflix-billing-update.com" → "netflix-billing-update" → flagged
        //    "paypal.com"                 → "paypal"                 → safe
        String domainLabel = getRegistrableDomain(host);
        if (PHISHING_WORDS.matcher(domainLabel).find()) {
            score += 4;
            reasons.append("Phishing keywords in domain; ");
        }

        // 6. Phishing keywords in subdomains
        //    "secure-login.verify.update.paypal.com" → flagged
        //    "www.paypal.com"                        → safe
        String subdomains = getSubdomains(host);
        if (!subdomains.isEmpty() && PHISHING_WORDS.matcher(subdomains).find()) {
            score += 3;
            reasons.append("Phishing keywords in subdomains; ");
        }

        // 7. Phishing keywords in path/query
        //    "evil.com/verify-account" → flagged
        //    "paypal.com/signin"       → low score, stays safe
        String pathAndQuery = path + (query.isEmpty() ? "" : "?" + query);
        if (PHISHING_WORDS.matcher(pathAndQuery).find()) {
            score += 2;
            reasons.append("Phishing keywords in path; ");
        }

        // 8. Suspicious encoding
        if (SUSPICIOUS_CHARS.matcher(pathAndQuery).find()) {
            score += 2;
            reasons.append("Suspicious encoding; ");
        }

        // 9. Long URL
        if (normalized.length() > 120) {
            score += 1;
            reasons.append("Long URL; ");
        }

        if (score >= 7) return "High Risk: "  + reasons;
        if (score >= 4) return "Suspicious: " + reasons;
        return "Likely Safe";
    }

    // "secure-login.verify.update.paypal.com" → "paypal"
    private String getRegistrableDomain(String host) {
        String[] parts = host.split("\\.");
        return parts.length >= 2 ? parts[parts.length - 2] : host;
    }

    // "secure-login.verify.update.paypal.com" → "secure-login.verify.update"
    private String getSubdomains(String host) {
        String[] parts = host.split("\\.");
        if (parts.length <= 2) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < parts.length - 2; i++) {
            if (i > 0) sb.append(".");
            sb.append(parts[i]);
        }
        return sb.toString();
    }
}