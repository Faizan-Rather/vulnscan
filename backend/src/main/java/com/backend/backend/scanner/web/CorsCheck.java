package com.backend.backend.scanner.web;

import com.backend.backend.finding.Finding;
import com.backend.backend.finding.Severity;
import com.backend.backend.scanner.ScanContext;
import com.backend.backend.scanner.ScanType;
import com.backend.backend.scanner.SecurityCheck;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Flags overly permissive CORS configurations. */
@Component
public class CorsCheck implements SecurityCheck {

    private static final String OWASP_CATEGORY = "A05:2021 Security Misconfiguration";

    @Override
    public String id() {
        return "WEB-CORS-001";
    }

    @Override
    public ScanType type() {
        return ScanType.WEB;
    }

    @Override
    public List<Finding> run(ScanContext ctx) throws Exception {
        List<CrawledPage> pages = new Crawler().crawl(ctx.targetUrl());
        List<Finding> findings = new ArrayList<>();

        for (CrawledPage page : pages) {
            Optional<String> allowOrigin = page.headers().firstValue("access-control-allow-origin");
            if (allowOrigin.isEmpty()) continue;   // no CORS header at all, nothing to flag

            String origin = allowOrigin.get().trim();
            boolean allowsCredentials = page.headers().firstValue("access-control-allow-credentials")
                    .map(v -> v.equalsIgnoreCase("true"))
                    .orElse(false);

            if (origin.equals("*") && allowsCredentials) {
                // This combination is invalid per spec in most browsers, but misconfigured
                // servers sometimes still send it, and it's the most dangerous combination possible.
                findings.add(Finding.builder(id(), Severity.CRITICAL,
                                "CORS allows any origin with credentials")
                        .description("This page sends Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true. "
                                + "This combination, if honored by a client, would let any website read this page's response while including the user's cookies or credentials.")
                        .file(page.url(), null)
                        .evidence("Access-Control-Allow-Origin: " + origin + ", Access-Control-Allow-Credentials: true")
                        .remediation("Never combine a wildcard origin with credentials. Reflect a specific, validated origin instead, or disable credentials for this endpoint.")
                        .owasp(OWASP_CATEGORY)
                        .build());
            } else if (origin.equals("*")) {
                findings.add(Finding.builder(id(), Severity.LOW,
                                "CORS allows any origin")
                        .description("This page allows any website to read its response via CORS. This is appropriate for fully public, non-sensitive data, but risky otherwise.")
                        .file(page.url(), null)
                        .evidence("Access-Control-Allow-Origin: *")
                        .remediation("If this response contains anything sensitive or user-specific, restrict Access-Control-Allow-Origin to a known list of trusted origins.")
                        .owasp(OWASP_CATEGORY)
                        .build());
            }
        }
        return findings;
    }
}