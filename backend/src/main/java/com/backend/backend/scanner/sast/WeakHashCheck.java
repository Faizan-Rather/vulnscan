package com.backend.backend.scanner.sast;

import com.backend.backend.finding.Finding;
import com.backend.backend.finding.Severity;
import com.backend.backend.scanner.ScanContext;
import com.backend.backend.scanner.ScanType;
import com.backend.backend.scanner.SecurityCheck;
import com.github.javaparser.StaticJavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

/** Flags use of MD5 or SHA-1, both considered cryptographically broken for security purposes. */
@Component
public class WeakHashCheck implements SecurityCheck {

    private static final String OWASP_CATEGORY = "A02:2021 Cryptographic Failures";
    private static final int MAX_FILE_BYTES = 2_000_000;
    private static final Set<String> WEAK_ALGORITHMS = Set.of("MD5", "SHA-1", "SHA1");
    private static final Set<String> SKIP_DIRS = Set.of("node_modules", ".git", "target", "build", "dist");

    @Override
    public String id() {
        return "SAST-HASH-001";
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

        unit.findAll(MethodCallExpr.class).forEach(call -> {
            if (!call.getNameAsString().equals("getInstance")) return;
            if (call.getArguments().isEmpty()) return;

            Expression firstArg = call.getArgument(0);
            if (!(firstArg instanceof StringLiteralExpr literal)) return;

            String algorithm = literal.asString().toUpperCase();
            if (WEAK_ALGORITHMS.contains(algorithm)) {
                int line = call.getBegin().map(p -> p.line).orElse(0);
                findings.add(Finding.builder(id(), Severity.MEDIUM,
                                "Weak hashing algorithm used: " + algorithm)
                        .description(algorithm + " is cryptographically broken and should not be used for passwords, "
                                + "tokens, or any security-sensitive purpose. Collisions can be deliberately created.")
                        .file(relativePath, line)
                        .evidence(call.toString())
                        .remediation("For passwords, use bcrypt, scrypt, or Argon2. For general hashing, use SHA-256 or SHA-3.")
                        .owasp(OWASP_CATEGORY)
                        .build());
            }
        });
    }

    private static boolean inSkippedDir(Path root, Path file) {
        for (Path part : root.relativize(file)) {
            if (SKIP_DIRS.contains(part.toString())) return true;
        }
        return false;
    }
}