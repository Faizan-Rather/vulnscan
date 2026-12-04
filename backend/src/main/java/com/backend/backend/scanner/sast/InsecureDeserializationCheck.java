package com.backend.backend.scanner.sast;

import com.backend.backend.finding.Finding;
import com.backend.backend.finding.Severity;
import com.backend.backend.scanner.ScanContext;
import com.backend.backend.scanner.ScanType;
import com.backend.backend.scanner.SecurityCheck;
import com.github.javaparser.StaticJavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.expr.MethodCallExpr;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

/** Flags calls to ObjectInputStream.readObject(), a well-known source of remote code execution
 *  when the input bytes come from an untrusted source. */
@Component
public class InsecureDeserializationCheck implements SecurityCheck {

    private static final String OWASP_CATEGORY = "A08:2021 Software and Data Integrity Failures";
    private static final int MAX_FILE_BYTES = 2_000_000;
    private static final Set<String> SKIP_DIRS = Set.of("node_modules", ".git", "target", "build", "dist");

    @Override
    public String id() {
        return "SAST-DESERIAL-001";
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
            if (!call.getNameAsString().equals("readObject")) return;
            // readObject() with no arguments is the ObjectInputStream deserialization call we care about.
            // (Other readObject overloads, e.g. on a custom class, would take arguments; this keeps false positives low.)
            if (!call.getArguments().isEmpty()) return;

            int line = call.getBegin().map(p -> p.line).orElse(0);
            findings.add(Finding.builder(id(), Severity.HIGH,
                            "Insecure deserialization via readObject()")
                    .description("This calls readObject() to deserialize data. If the underlying bytes come from an "
                            + "untrusted source (a network connection, an uploaded file, user input), an attacker can "
                            + "craft malicious serialized data that executes arbitrary code when deserialized.")
                    .file(relativePath, line)
                    .evidence(call.toString())
                    .remediation("Avoid deserializing untrusted data entirely. If unavoidable, use a look-ahead "
                            + "deserialization filter (ObjectInputFilter) to restrict which classes can be deserialized, "
                            + "or switch to a safer format like JSON with a schema.")
                    .owasp(OWASP_CATEGORY)
                    .build());
        });
    }

    private static boolean inSkippedDir(Path root, Path file) {
        for (Path part : root.relativize(file)) {
            if (SKIP_DIRS.contains(part.toString())) return true;
        }
        return false;
    }
}