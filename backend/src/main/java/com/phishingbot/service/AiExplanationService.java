package com.phishingbot.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.util.List;
import java.util.Map;

@Service
public class AiExplanationService {

    private final RestClient restClient;
    private final String deploymentName;

    public AiExplanationService(
            @Value("${phishing.ai.azure-openai-endpoint}") String endpoint,
            @Value("${phishing.ai.azure-openai-key}") String apiKey,
            @Value("${phishing.ai.deployment-name}") String deploymentName) {
        this.deploymentName = deploymentName;
        this.restClient = RestClient.builder()
                .baseUrl(endpoint)
                .defaultHeader("api-key", apiKey)
                .defaultHeader("Content-Type", "application/json")
                .build();
    }

    public String explain(String message, RiskEngine.RiskResult riskResult) {
        if (!riskResult.isPhishing() && riskResult.score() < 25) {
            return "This message appears to be safe. No significant phishing indicators were detected.";
        }

        String prompt = buildPrompt(message, riskResult);

        try {
            Map<String, Object> requestBody = Map.of(
                    "messages", List.of(
                            Map.of("role", "system", "content", getSystemPrompt()),
                            Map.of("role", "user", "content", prompt)
                    ),
                    "max_tokens", 300,
                    "temperature", 0.3
            );

            Map<?, ?> response = restClient.post()
                    .uri("/openai/deployments/{deployment}/chat/completions?api-version=2024-02-01",
                            deploymentName)
                    .body(requestBody)
                    .retrieve()
                    .body(Map.class);

            if (response != null) {
                List<?> choices = (List<?>) response.get("choices");
                if (choices != null && !choices.isEmpty()) {
                    Map<?, ?> choice = (Map<?, ?>) choices.get(0);
                    Map<?, ?> messageObj = (Map<?, ?>) choice.get("message");
                    return (String) messageObj.get("content");
                }
            }
        } catch (Exception e) {
            // Fallback to rule-based explanation if AI is unavailable
            return buildFallbackExplanation(riskResult);
        }

        return buildFallbackExplanation(riskResult);
    }

    private String getSystemPrompt() {
        return """
                You are a cybersecurity expert explaining phishing risks to non-technical users.
                Provide clear, concise explanations of why a message may be a phishing attempt.
                Focus on specific indicators found and actionable advice.
                Keep responses under 3 sentences.
                """;
    }

    private String buildPrompt(String message, RiskEngine.RiskResult riskResult) {
        return """
                Analyse this message for phishing indicators and explain the risk to the user.
                
                Risk Score: %d/100 (%s)
                Detected Indicators: %s
                
                Message:
                "%s"
                
                Provide a brief, user-friendly explanation of why this is suspicious and what the user should do.
                """.formatted(
                riskResult.score(),
                riskResult.level(),
                String.join(", ", riskResult.indicators()),
                message.length() > 500 ? message.substring(0, 500) + "..." : message
        );
    }

    private String buildFallbackExplanation(RiskEngine.RiskResult riskResult) {
        StringBuilder sb = new StringBuilder();
        sb.append("⚠️ This message has been flagged as potentially dangerous (Risk: ")
                .append(riskResult.level()).append(", Score: ").append(riskResult.score()).append("/100). ");

        if (!riskResult.indicators().isEmpty()) {
            sb.append("Key concerns: ").append(String.join("; ", riskResult.indicators())).append(". ");
        }

        sb.append("Do not click any links or provide personal information. Report this message to your IT team.");
        return sb.toString();
    }
}
