package com.backend.backend.scanner.sast;

import com.backend.backend.finding.Finding;
import com.backend.backend.finding.Severity;
import com.backend.backend.scanner.ScanContext;
import com.backend.backend.scanner.ScanType;
import com.backend.backend.scanner.SecurityCheck;
import com.github.javaparser.StaticJavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.expr.BinaryExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

/** Flags SQL statements built by string concatenation with a variable, a classic SQL injection pattern. */
@Component
public class SqlConcatCheck implements SecurityCheck {

    private static final String OWASP_CATEGORY = "A03:2021 Injection";
    private static final int MAX_FILE_BYTES = 2_000_000;
    private static final Set<String> SQL_METHODS = Set.of(
            "executeQuery", "executeUpdate", "execute", "prepareStatement");
    private static final Set<String> SKIP_DIRS = Set.of("node_modules", ".git", "target", "build", "dist");

    @Override
    public String id() {
        return "SAST-SQLI-001";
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
            return;   // not valid Java, or uses a language feature our parser version doesn't support
        }

        String relativePath = root.relativize(file).toString();

        unit.findAll(MethodCallExpr.class).forEach(call -> {
            if (!SQL_METHODS.contains(call.getNameAsString())) return;
            if (call.getArguments().isEmpty()) return;

            Expression firstArg = call.getArgument(0);
            if (isConcatenationWithVariable(firstArg)) {
                int line = call.getBegin().map(p -> p.line).orElse(0);
                findings.add(Finding.builder(id(), Severity.HIGH,
                                "SQL query built with string concatenation")
                        .description("A SQL statement passed to " + call.getNameAsString()
                                + "(...) is built by joining a variable into the query string with '+'. "
                                + "If any part of that variable comes from user input, this allows SQL injection.")
                        .file(relativePath, line)
                        .evidence(call.toString().length() > 200 ? call.toString().substring(0, 200) + "..." : call.toString())
                        .remediation("Use a PreparedStatement with '?' placeholders and setString/setInt, etc., instead of concatenating values into the SQL string.")
                        .owasp(OWASP_CATEGORY)
                        .build());
            }
        });
    }

    /** True if expr is a '+' expression where at least one side is a plain variable (not a literal). */
    private boolean isConcatenationWithVariable(Expression expr) {
        if (!(expr instanceof BinaryExpr binary)) return false;
        if (binary.getOperator() != BinaryExpr.Operator.PLUS) return false;

        return containsVariable(binary.getLeft()) || containsVariable(binary.getRight());
    }

    /** Recursively checks whether a '+' chain contains a plain variable reference anywhere in it. */
    private boolean containsVariable(Expression expr) {
        if (expr instanceof NameExpr) return true;
        if (expr instanceof BinaryExpr be && be.getOperator() == BinaryExpr.Operator.PLUS) {
            return containsVariable(be.getLeft()) || containsVariable(be.getRight());
        }
        return false;
    }

    private static boolean inSkippedDir(Path root, Path file) {
        for (Path part : root.relativize(file)) {
            if (SKIP_DIRS.contains(part.toString())) return true;
        }
        return false;
    }
}