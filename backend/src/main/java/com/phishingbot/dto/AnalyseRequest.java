package com.phishingbot.dto;

import jakarta.validation.constraints.NotBlank;

public record AnalyseRequest(
        @NotBlank(message = "Message content is required")
        String message,
        String senderEmail,
        String senderName
) {
}
