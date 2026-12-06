package com.backend.backend.scanner.sast;

import com.backend.backend.finding.Finding;
import com.backend.backend.scanner.ScanContext;
import com.backend.backend.scanner.ScanType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class HardcodedCredentialCheckTest {

    @TempDir
    Path tempDir;

    private final HardcodedCredentialCheck check = new HardcodedCredentialCheck();

    @Test
    void detectsHardcodedPassword() throws Exception {
        Path file = tempDir.resolve("Config.java");
        Files.writeString(file, """
                public class Config {
                    private String dbPassword = "RealPassword123";
                }
                """);

        List<Finding> findings = check.run(new ScanContext(ScanType.CODE, tempDir, null));

        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getTitle()).contains("dbPassword");
        assertThat(findings.get(0).getEvidence()).doesNotContain("RealPassword123");
    }

    @Test
    void ignoresPlaceholderValue() throws Exception {
        Path file = tempDir.resolve("Config2.java");
        Files.writeString(file, """
                public class Config2 {
                    private String password = "changeme";
                }
                """);

        List<Finding> findings = check.run(new ScanContext(ScanType.CODE, tempDir, null));

        assertThat(findings).isEmpty();
    }

    @Test
    void ignoresNonCredentialVariableName() throws Exception {
        Path file = tempDir.resolve("Config3.java");
        Files.writeString(file, """
                public class Config3 {
                    private String username = "admin";
                }
                """);

        List<Finding> findings = check.run(new ScanContext(ScanType.CODE, tempDir, null));

        assertThat(findings).isEmpty();
    }
}