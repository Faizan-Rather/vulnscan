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

/** Probes URL query parameters with a harmless marker string to detect reflected XSS. */
@Component
public class ReflectedXssCheck implements SecurityCheck {

    private static final String OWASP_CATEGORY = "A03:2021 Injection";
    private static final String MARKER = "vsxss1a2b3c";
    private static final String PROBE = "<" + MARKER + ">";
    private static final Pattern PARAM_PATTERN = Pattern.compile("[?&]([a-zA-Z0-9_]+)=");

    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @Override
    public String id() {
        return "WEB-XSS-001";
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
                if (body != null && body.contains(PROBE)) {
                    findings.add(Finding.builder(id(), Severity.HIGH,
                                    "Possible reflected XSS in parameter \"" + param + "\"")
                            .description("A test marker submitted in this parameter was reflected back in the page unescaped. "
                                    + "If user input is not properly encoded before being written into the page, an attacker could inject a script that runs in victims' browsers.")
                            .file(testUrl, null)
                            .evidence("Submitted: " + PROBE + " — found unescaped in the response")
                            .remediation("HTML-encode all user input before rendering it in a page, or use a templating engine that does this automatically.")
                            .owasp(OWASP_CATEGORY)
                            .build());
                }
            }
        }
        return findings;
    }

    private static List<String> extractParams(String url) {
        List<String> params = new ArrayList<>();
        Matcher m = PARAM_PATTERN.matcher(url);
        while (m.find()) params.add(m.group(1));
        return params;
    }

    /** Replaces one parameter's value in the URL with the probe, leaving the rest unchanged. */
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