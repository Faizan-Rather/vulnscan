package com.backend.backend.scanner.sast;

import com.backend.backend.finding.Finding;
import com.backend.backend.finding.Severity;
import com.backend.backend.scanner.ScanContext;
import com.backend.backend.scanner.ScanType;
import com.backend.backend.scanner.SecurityCheck;
import com.github.javaparser.StaticJavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/** Flags variables named like a credential that are assigned a hardcoded string literal. */
@Component
public class HardcodedCredentialCheck implements SecurityCheck {

    private static final String OWASP_CATEGORY = "A07:2021 Identification and Authentication Failures";
    private static final int MAX_FILE_BYTES = 2_000_000;
    private static final Set<String> SKIP_DIRS = Set.of("node_modules", ".git", "target", "build", "dist");

    private static final Pattern SUSPICIOUS_NAME = Pattern.compile(
            "(?i)(password|passwd|secret|api[_]?key|access[_]?token|auth[_]?token|private[_]?key)");

    private static final Set<String> PLACEHOLDERS = Set.of(
            "", "changeme", "example", "your_password_here", "xxxx", "placeholder", "dummy", "test", "todo");

    @Override
    public String id() {
        return "SAST-CREDS-001";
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
                    .filter(f -> f.toString().endsWith(".java"))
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

    private void scanFile(Path root, Path file, List<Finding> findings) {
        CompilationUnit unit;
        try {
            unit = StaticJavaParser.parse(file);
        } catch (Exception e) {
            return;
        }

        String relativePath = root.relativize(file).toString();

        unit.findAll(VariableDeclarator.class).forEach(decl -> {
            String name = decl.getNameAsString();
            if (!SUSPICIOUS_NAME.matcher(name).find()) return;

            Expression initializer = decl.getInitializer().orElse(null);
            if (!(initializer instanceof StringLiteralExpr literal)) return;

            String value = literal.asString();
            if (looksLikePlaceholder(value)) return;

            int line = decl.getBegin().map(p -> p.line).orElse(0);
            findings.add(Finding.builder(id(), Severity.HIGH,
                            "Hardcoded credential in variable \"" + name + "\"")
                    .description("A variable named like a credential is assigned a literal string directly in the source code. "
                            + "Anyone with access to the code or its compiled form can read this value.")
                    .file(relativePath, line)
                    .evidence(name + " = \"" + mask(value) + "\"")
                    .remediation("Load this value from an environment variable, a secrets manager, or a configuration file excluded from version control.")
                    .owasp(OWASP_CATEGORY)
                    .build());
        });
    }

    private static boolean looksLikePlaceholder(String value) {
        String lower = value.toLowerCase().trim();
        if (PLACEHOLDERS.contains(lower)) return true;
        if (value.length() < 4) return true;         // too short to be a meaningful real secret
        return lower.contains("${") || lower.contains("<") || lower.contains("your_");
    }

    /** Never store the full secret, just enough to recognize it. */
    private static String mask(String value) {
        return value.length() <= 4 ? "****" : value.substring(0, 2) + "****";
    }

    private static boolean inSkippedDir(Path root, Path file) {
        for (Path part : root.relativize(file)) {
            if (SKIP_DIRS.contains(part.toString())) return true;
        }
        return false;
    }
}