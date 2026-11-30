package com.backend.backend.scanner.web;

import com.backend.backend.finding.Finding;
import com.backend.backend.finding.Severity;
import com.backend.backend.scanner.ScanContext;
import com.backend.backend.scanner.ScanType;
import com.backend.backend.scanner.SecurityCheck;
import com.backend.backend.security.SsrfGuard;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Probes URL query parameters with a single quote to detect SQL errors leaking into responses. */
@Component
public class SqlInjectionSignalCheck implements SecurityCheck {

    private static final String OWASP_CATEGORY = "A03:2021 Injection";
    private static final String PROBE = "'";
    private static final Pattern PARAM_PATTERN = Pattern.compile("[?&]([a-zA-Z0-9_]+)=");

    /** Error message fragments from common databases. Lowercase, checked against a lowercased body. */
    private static final List<String> ERROR_SIGNATURES = List.of(
            "you have an error in your sql syntax",       // MySQL
            "unterminated quoted string",                  // SQLite / Postgres-style
            "unclosed quotation mark",                      // SQL Server
            "pg_query():",                                  // PostgreSQL via PHP
            "org.postgresql.util.psqlexception",            // PostgreSQL via Java
            "sqlstate",                                      // generic SQL error code marker
            "ora-00933",                                     // Oracle
            "sqlite3.operationalerror",                      // SQLite via Python
            "warning: mysql"                                 // PHP MySQL warnings
    );

    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @Override
    public String id() {
        return "WEB-SQLI-001";
    }

    @Override
    public ScanType type() {
        return ScanType.WEB;
    }

    @Override
    public List<Finding> run(ScanContext ctx) throws Exception {
        List<CrawledPage> pages = new Crawler().crawl(ctx.targetUrl());
        List<Finding> findings = new ArrayList<>();
        Set<String> tested = new LinkedHashSet<>();

        for (CrawledPage page : pages) {
            for (String param : extractParams(page.url())) {
                String testUrl = buildTestUrl(page.url(), param, PROBE);
                if (testUrl == null || !tested.add(testUrl)) continue;

                try {
                    SsrfGuard.check(testUrl);
                } catch (SsrfGuard.SsrfBlockedException e) {
                    continue;
                }

                String body = fetch(testUrl);
                String matchedSignature = findErrorSignature(body);
                if (matchedSignature != null) {
                    findings.add(Finding.builder(id(), Severity.CRITICAL,
                                    "Possible SQL injection in parameter \"" + param + "\"")
                            .description("Submitting a single quote into this parameter caused a database error message to appear in the response. "
                                    + "This strongly suggests user input is being inserted directly into a SQL query without proper escaping or parameterization.")
                            .file(testUrl, null)
                            .evidence("Submitted: ' — response contained: \"" + matchedSignature + "\"")
                            .remediation("Use parameterized queries or prepared statements everywhere user input reaches the database. Never build SQL with string concatenation.")
                            .owasp(OWASP_CATEGORY)
                            .build());
                }
            }
        }
        return findings;
    }

    private static String findErrorSignature(String body) {
        if (body == null) return null;
        String lower = body.toLowerCase();
        for (String signature : ERROR_SIGNATURES) {
            if (lower.contains(signature)) return signature;
        }
        return null;
    }

    private static List<String> extractParams(String url) {
        List<String> params = new ArrayList<>();
        Matcher m = PARAM_PATTERN.matcher(url);
        while (m.find()) params.add(m.group(1));
        return params;
    }

    private static String buildTestUrl(String url, String param, String probeValue) {
        try {
            String encoded = java.net.URLEncoder.encode(probeValue, "UTF-8");
            return url.replaceAll("([?&]" + Pattern.quote(param) + "=)[^&]*", "$1" + encoded);
        } catch (Exception e) {
            return null;
        }
    }

    private String fetch(String url) {
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(8))
                    .header("User-Agent", "VulnScan/1.0 (authorized security scan)")
                    .GET()
                    .build();
            return client.send(request, HttpResponse.BodyHandlers.ofString()).body();
        } catch (Exception e) {
            return null;
        }
    }
}