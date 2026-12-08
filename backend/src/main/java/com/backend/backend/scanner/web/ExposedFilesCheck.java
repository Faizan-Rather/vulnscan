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
import java.util.List;
import java.util.Map;

/** Probes for common sensitive files that should never be publicly reachable. */
@Component
public class ExposedFilesCheck implements SecurityCheck {

    private static final String OWASP_CATEGORY = "A05:2021 Security Misconfiguration";

    /** path -> (severity, description) */
    private static final Map<String, Severity> SENSITIVE_PATHS = Map.of(
            "/.env", Severity.CRITICAL,
            "/.git/config", Severity.CRITICAL,
            "/.git/HEAD", Severity.HIGH,
            "/wp-config.php.bak", Severity.CRITICAL,
            "/backup.zip", Severity.HIGH,
            "/.well-known/vulnscan-verify.txt", Severity.INFO   // expected to exist; see note below
    );

    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @Override
    public String id() {
        return "WEB-EXPOSED-001";
    }

    @Override
    public ScanType type() {
        return ScanType.WEB;
    }

    @Override
    public List<Finding> run(ScanContext ctx) throws Exception {
        List<Finding> findings = new ArrayList<>();
        String targetUrl = ctx.targetUrl();
        if (targetUrl == null || targetUrl.isBlank()) return findings;
        String base = targetUrl.replaceAll("/+$", "");
        for (Map.Entry<String, Severity> entry : SENSITIVE_PATHS.entrySet()) {
            String path = entry.getKey();
            if (path.equals("/.well-known/vulnscan-verify.txt")) continue;   // our own file, not a real finding

            String url = base + path;
            try {
                SsrfGuard.check(url);
            } catch (SsrfGuard.SsrfBlockedException e) {
                continue;
            }

            try {
                HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                        .timeout(Duration.ofSeconds(8))
                        .header("User-Agent", "VulnScan/1.0 (authorized security scan)")
                        .GET()
                        .build();
                HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());

                if (response.statusCode() == 200 && looksLikeRealContent(response.body())) {
                    findings.add(Finding.builder(id(), entry.getValue(),
                                    "Sensitive file exposed: " + path)
                            .description("This path returned a 200 response with content, meaning it's publicly accessible. "
                                    + "Files like this often contain credentials, source code, or internal configuration.")
                            .file(url, null)
                            .evidence("HTTP 200, " + response.body().length() + " bytes")
                            .remediation("Remove this file from the public web root, or configure the server to block access to it.")
                            .owasp(OWASP_CATEGORY)
                            .build());
                }
            } catch (Exception e) {
                // Connection failure, timeout, etc. Not a finding, just means we couldn't check this one.
            }
        }
        return findings;
    }

    /** A very short or empty body is probably a custom "not found" page, not real exposed content. */
    private static boolean looksLikeRealContent(String body) {
        return body != null && body.trim().length() > 10;
    }
}