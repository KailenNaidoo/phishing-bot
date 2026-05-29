package com.phishingbot.controller;

import com.phishingbot.dto.AnalyseRequest;
import com.phishingbot.dto.AnalyseResponse;
import com.phishingbot.service.PhishingDetectionService;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class AnalyseController {

    private final PhishingDetectionService phishingDetectionService;

    public AnalyseController(PhishingDetectionService phishingDetectionService) {
        this.phishingDetectionService = phishingDetectionService;
    }

    @PostMapping("/analyse")
    public ResponseEntity<AnalyseResponse> analyse(@Valid @RequestBody AnalyseRequest request) {
        AnalyseResponse response = phishingDetectionService.analyse(request);
        return ResponseEntity.ok(response);
    }
}
