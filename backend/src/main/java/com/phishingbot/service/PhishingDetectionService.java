package com.phishingbot.service;

import com.phishingbot.dto.AnalyseRequest;
import com.phishingbot.dto.AnalyseResponse;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
public class PhishingDetectionService {

    private final RiskEngine riskEngine;
    private final AiExplanationService aiExplanationService;
    private final UrlScannerService urlScannerService;

    public PhishingDetectionService(RiskEngine riskEngine,
                                    AiExplanationService aiExplanationService,
                                    UrlScannerService urlScannerService) {
        this.riskEngine = riskEngine;
        this.aiExplanationService = aiExplanationService;
        this.urlScannerService = urlScannerService;
    }

    public AnalyseResponse analyse(AnalyseRequest request) {
        // Step 1: Scan URLs in the message
        List<AnalyseResponse.UrlScanResult> urlResults = urlScannerService.scanUrls(request.message());

        // Step 2: Calculate risk score
        RiskEngine.RiskResult riskResult = riskEngine.evaluate(request, urlResults);

        // Step 3: Generate AI explanation
        String explanation = aiExplanationService.explain(request.message(), riskResult);

        return new AnalyseResponse(
                riskResult.isPhishing(),
                riskResult.score(),
                riskResult.level(),
                explanation,
                riskResult.indicators(),
                urlResults
        );
    }
}
