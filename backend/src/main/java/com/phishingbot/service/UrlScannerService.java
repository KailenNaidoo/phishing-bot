package com.phishingbot.service;

import com.phishingbot.dto.AnalyseResponse;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class UrlScannerService {

    private static final Pattern URL_PATTERN = Pattern.compile(
            "(https?://[\\w\\-._~:/?#\\[\\]@!$&'()*+,;=%]+)",
            Pattern.CASE_INSENSITIVE
    );

    private static final List<String> SUSPICIOUS_TLDS = List.of(
            ".xyz", ".top", ".click", ".loan", ".work", ".gq", ".ml", ".cf", ".tk"
    );

    private static final List<String> TRUSTED_DOMAINS = List.of(
            "microsoft.com", "google.com", "apple.com", "github.com",
            "linkedin.com", "office.com", "outlook.com", "live.com"
    );

    public List<AnalyseResponse.UrlScanResult> scanUrls(String message) {
        List<AnalyseResponse.UrlScanResult> results = new ArrayList<>();
        Matcher matcher = URL_PATTERN.matcher(message);

        while (matcher.find()) {
            String url = matcher.group(1);
            results.add(analyseUrl(url));
        }

        return results;
    }

    private AnalyseResponse.UrlScanResult analyseUrl(String url) {
        List<String> reasons = new ArrayList<>();

        try {
            URI uri = URI.create(url);
            String host = uri.getHost();

            if (host == null) {
                return new AnalyseResponse.UrlScanResult(url, true, "Invalid URL structure");
            }

            // Check for IP address instead of domain
            if (host.matches("\\d+\\.\\d+\\.\\d+\\.\\d+")) {
                reasons.add("Uses IP address instead of domain name");
            }

            // Check for suspicious TLDs
            for (String tld : SUSPICIOUS_TLDS) {
                if (host.endsWith(tld)) {
                    reasons.add("Uses suspicious top-level domain: " + tld);
                    break;
                }
            }

            // Check for lookalike domains (e.g., micros0ft.com, g00gle.com)
            if (containsHomoglyphs(host)) {
                reasons.add("Domain contains character substitutions (possible lookalike)");
            }

            // Check for excessive subdomains
            long dotCount = host.chars().filter(c -> c == '.').count();
            if (dotCount > 3) {
                reasons.add("Excessive subdomains (possible obfuscation)");
            }

            // Check if it's a known trusted domain
            boolean isTrusted = TRUSTED_DOMAINS.stream().anyMatch(host::endsWith);
            if (isTrusted && reasons.isEmpty()) {
                return new AnalyseResponse.UrlScanResult(url, false, "Known trusted domain");
            }

            // Check for URL shorteners
            if (isUrlShortener(host)) {
                reasons.add("URL shortener detected (hides true destination)");
            }

        } catch (Exception e) {
            reasons.add("Malformed URL");
        }

        boolean isSuspicious = !reasons.isEmpty();
        String reason = isSuspicious ? String.join("; ", reasons) : "No issues detected";

        return new AnalyseResponse.UrlScanResult(url, isSuspicious, reason);
    }

    private boolean containsHomoglyphs(String host) {
        // Check for common character substitutions
        return host.matches(".*[0-9].*") && (
                host.contains("micr0") || host.contains("g00g") ||
                host.contains("amaz0") || host.contains("paypa1") ||
                host.contains("app1e") || host.contains("netf1")
        );
    }

    private boolean isUrlShortener(String host) {
        List<String> shorteners = List.of(
                "bit.ly", "tinyurl.com", "t.co", "goo.gl",
                "ow.ly", "is.gd", "buff.ly", "short.link"
        );
        return shorteners.contains(host);
    }
}
