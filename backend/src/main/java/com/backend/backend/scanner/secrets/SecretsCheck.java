package com.backend.backend.scanner.secrets;

import com.backend.backend.finding.Finding;
import com.backend.backend.finding.Severity;
import com.backend.backend.scanner.ScanContext;
import com.backend.backend.scanner.ScanType;
import com.backend.backend.scanner.SecurityCheck;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/** Scans any text file for known credential formats and generic high-entropy secrets,
 *  independent of HardcodedCredentialCheck (which only looks at Java variable names). */
@Component
public class SecretsCheck implements SecurityCheck {

    private static final String OWASP_CATEGORY = "A07:2021 Identification and Authentication Failures";
    private static final int MAX_FILE_BYTES = 1_000_000;
    private static final Set<String> SKIP_DIRS = Set.of("node_modules", ".git", "target", "build", "dist");
    private static final Set<String> SCANNABLE_EXTENSIONS = Set.of(
            "java", "properties", "yml", "yaml", "xml", "json", "env", "txt", "js", "ts", "py");

    private record Pattern2(String name, Pattern regex, Severity severity) {}

    private static final List<Pattern2> KNOWN_FORMATS = List.of(
            new Pattern2("AWS Access Key", Pattern.compile("AKIA[0-9A-Z]{16}"), Severity.CRITICAL),
            new Pattern2("Stripe Live Key", Pattern.compile("sk_live_[0-9a-zA-Z]{20,}"), Severity.CRITICAL),
            new Pattern2("GitHub Token", Pattern.compile("gh[pousr]_[0-9a-zA-Z]{36,}"), Severity.CRITICAL),
            new Pattern2("Generic High-Entropy Secret", Pattern.compile("[0-9a-zA-Z]{32,}"), Severity.MEDIUM)
    );

    @Override
    public String id() {
        return "SECRETS-001";
    }

    @Override
    public ScanType type() {
        return ScanType.CODE;
    }

    @Override
    public List<Finding> run(ScanContext ctx) throws Exception {
        List<Finding> findings = new ArrayList<>();
        Path root = ctx.sourceRoot();
        if (root == null) return findings;

        try (Stream<Path> files = Files.walk(root, 12)) {
            for (Path file : files.filter(Files::isRegularFile)
                    .filter(this::hasScannableExtension)
                    .filter(f -> !inSkippedDir(root, f))
                    .toList()) {
                try {
                    if (Files.size(file) > MAX_FILE_BYTES) continue;
                    scanFile(root, file, findings);
                } catch (IOException e) {
                    // Unreadable file, skip it rather than fail the whole scan.
                }
            }
        }
        return findings;
    }

    private void scanFile(Path root, Path file, List<Finding> findings) throws IOException {
        List<String> lines = Files.readAllLines(file);
        String relativePath = root.relativize(file).toString();

        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            for (Pattern2 pattern : KNOWN_FORMATS) {
                Matcher matcher = pattern.regex().matcher(line);
                if (matcher.find()) {
                    String match = matcher.group();
                    if (pattern.name().equals("Generic High-Entropy Secret") && !looksLikeRealSecret(line, match)) {
                        continue;
                    }
                    findings.add(Finding.builder(id(), pattern.severity(),
                                    pattern.name() + " found in source")
                            .description("A string matching the format of a " + pattern.name().toLowerCase()
                                    + " was found. If this is a real credential, anyone with access to this code can use it.")
                            .file(relativePath, i + 1)
                            .evidence(mask(match))
                            .remediation("Revoke and rotate this credential immediately, then load it from an environment variable or a secrets manager.")
                            .owasp(OWASP_CATEGORY)
                            .build());
                    break;   // one finding per line, avoid noisy duplicates from overlapping patterns
                }
            }
        }
    }

    /** Reduces false positives for the generic pattern: only flag it near words like key/secret/token/password,
     *  since a bare 32-character alphanumeric string alone is too common (hashes, IDs, etc.) to always be a secret. */
    private static boolean looksLikeRealSecret(String line, String match) {
        String lower = line.toLowerCase();
        return lower.contains("key") || lower.contains("secret") || lower.contains("token") || lower.contains("password");
    }

    private static String mask(String value) {
        return value.length() <= 8 ? "****" : value.substring(0, 4) + "****";
    }

    private boolean hasScannableExtension(Path file) {
        String name = file.getFileName().toString();
        int dot = name.lastIndexOf('.');
        return dot >= 0 && SCANNABLE_EXTENSIONS.contains(name.substring(dot + 1).toLowerCase());
    }

    private static boolean inSkippedDir(Path root, Path file) {
        for (Path part : root.relativize(file)) {
            if (SKIP_DIRS.contains(part.toString())) return true;
        }
        return false;
    }
}