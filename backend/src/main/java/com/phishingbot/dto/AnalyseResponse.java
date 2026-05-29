package com.phishingbot.dto;

import java.util.List;

public record AnalyseResponse(
        boolean isPhishing,
        int riskScore,
        String riskLevel,
        String explanation,
        List<String> indicators,
        List<UrlScanResult> urlResults
) {

    public record UrlScanResult(
            String url,
            boolean isSuspicious,
            String reason
    ) {
    }
}
