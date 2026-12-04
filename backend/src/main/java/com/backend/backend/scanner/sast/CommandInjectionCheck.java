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
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

/** Flags Runtime.exec() or new ProcessBuilder() calls built with string concatenation involving a variable. */
@Component
public class CommandInjectionCheck implements SecurityCheck {

    private static final String OWASP_CATEGORY = "A03:2021 Injection";
    private static final int MAX_FILE_BYTES = 2_000_000;
    private static final Set<String> SKIP_DIRS = Set.of("node_modules", ".git", "target", "build", "dist");

    @Override
    public String id() {
        return "SAST-CMDI-001";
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

        // Runtime.exec("ping " + host)
        unit.findAll(MethodCallExpr.class).forEach(call -> {
            if (!call.getNameAsString().equals("exec")) return;
            if (call.getArguments().isEmpty()) return;
            checkArgument(call.getArgument(0), call.toString(), relativePath, call.getBegin().map(p -> p.line).orElse(0), findings);
        });

        // new ProcessBuilder("sh", "-c", "ping " + host)
        unit.findAll(ObjectCreationExpr.class).forEach(creation -> {
            if (!creation.getTypeAsString().equals("ProcessBuilder")) return;
            for (Expression arg : creation.getArguments()) {
                checkArgument(arg, creation.toString(), relativePath, creation.getBegin().map(p -> p.line).orElse(0), findings);
            }
        });
    }

    private void checkArgument(Expression argument, String callText, String relativePath, int line, List<Finding> findings) {
        if (!isConcatenationWithVariable(argument)) return;

        findings.add(Finding.builder(id(), Severity.CRITICAL,
                        "System command built with string concatenation")
                .description("A command passed to exec() or ProcessBuilder is built by joining a variable into the "
                        + "command string with '+'. If any part of that variable comes from user input, an attacker "
                        + "could inject additional commands to run arbitrary code on the server.")
                .file(relativePath, line)
                .evidence(callText.length() > 200 ? callText.substring(0, 200) + "..." : callText)
                .remediation("Avoid building shell commands from user input. If unavoidable, use the ProcessBuilder "
                        + "array form with each argument as a separate element (never passed through a shell), and "
                        + "validate the input against a strict allow-list.")
                .owasp(OWASP_CATEGORY)
                .build());
    }

    /** Same logic as SqlConcatCheck: true if expr is a '+' chain containing a plain variable reference. */
    private boolean isConcatenationWithVariable(Expression expr) {
        if (!(expr instanceof BinaryExpr binary)) return false;
        if (binary.getOperator() != BinaryExpr.Operator.PLUS) return false;
        return containsVariable(binary.getLeft()) || containsVariable(binary.getRight());
    }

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