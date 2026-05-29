package com.phishingbot.service;

import com.phishingbot.dto.AnalyseRequest;
import com.phishingbot.dto.AnalyseResponse;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

@Service
public class RiskEngine {

    private static final Pattern URGENCY_PATTERN = Pattern.compile(
            "(?i)(urgent|immediately|act now|expire|suspend|verify your|confirm your identity|limited time)",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern CREDENTIAL_REQUEST_PATTERN = Pattern.compile(
            "(?i)(password|login|credential|ssn|social security|bank account|credit card|cvv)",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern SUSPICIOUS_SENDER_PATTERN = Pattern.compile(
            "(?i)(noreply|no-reply|support@.*(?!microsoft|google|apple))",
            Pattern.CASE_INSENSITIVE
    );

    public RiskResult evaluate(AnalyseRequest request, List<AnalyseResponse.UrlScanResult> urlResults) {
        List<String> indicators = new ArrayList<>();
        int score = 0;

        // Check for urgency language
        if (URGENCY_PATTERN.matcher(request.message()).find()) {
            score += 25;
            indicators.add("Contains urgency language designed to pressure quick action");
        }

        // Check for credential requests
        if (CREDENTIAL_REQUEST_PATTERN.matcher(request.message()).find()) {
            score += 30;
            indicators.add("Requests sensitive credentials or personal information");
        }

        // Check for suspicious URLs
        long suspiciousUrlCount = urlResults.stream()
                .filter(AnalyseResponse.UrlScanResult::isSuspicious)
                .count();
        if (suspiciousUrlCount > 0) {
            score += (int) (suspiciousUrlCount * 20);
            indicators.add("Contains " + suspiciousUrlCount + " suspicious URL(s)");
        }

        // Check sender
        if (request.senderEmail() != null && SUSPICIOUS_SENDER_PATTERN.matcher(request.senderEmail()).find()) {
            score += 15;
            indicators.add("Sender email matches suspicious patterns");
        }

        // Check for mismatched display name vs email
        if (request.senderName() != null && request.senderEmail() != null) {
            if (looksLikeSpoofedName(request.senderName(), request.senderEmail())) {
                score += 20;
                indicators.add("Sender display name may not match email domain");
            }
        }

        // Cap score at 100
        score = Math.min(score, 100);

        String level = calculateLevel(score);
        boolean isPhishing = score >= 50;

        return new RiskResult(isPhishing, score, level, indicators);
    }

    private boolean looksLikeSpoofedName(String name, String email) {
        String nameLower = name.toLowerCase();
        String emailDomain = email.substring(email.indexOf('@') + 1).toLowerCase();

        // If name contains a well-known brand but email domain doesn't match
        List<String> brands = List.of("microsoft", "google", "apple", "amazon", "paypal", "netflix");
        for (String brand : brands) {
            if (nameLower.contains(brand) && !emailDomain.contains(brand)) {
                return true;
            }
        }
        return false;
    }

    private String calculateLevel(int score) {
        if (score >= 75) return "CRITICAL";
        if (score >= 50) return "HIGH";
        if (score >= 25) return "MEDIUM";
        return "LOW";
    }

    public record RiskResult(
            boolean isPhishing,
            int score,
            String level,
            List<String> indicators
    ) {
    }
}
