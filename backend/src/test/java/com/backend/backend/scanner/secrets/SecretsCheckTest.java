package com.backend.backend.scanner.secrets;

import com.backend.backend.finding.Finding;
import com.backend.backend.scanner.ScanContext;
import com.backend.backend.scanner.ScanType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class SecretsCheckTest {

    @TempDir
    Path tempDir;

    private final SecretsCheck check = new SecretsCheck();

    @Test
    void detectsStripeLiveKey() throws Exception {
        Path file = tempDir.resolve("Config.java");
        Files.writeString(file, "String key = \"sk_live_" + "x".repeat(40) + "\";");

        List<Finding> findings = check.run(new ScanContext(ScanType.CODE, tempDir, null));

        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getTitle()).contains("Stripe Live Key");
        assertThat(findings.get(0).getEvidence()).doesNotContain("sk_live_" + "x".repeat(40));    }

    @Test
    void detectsAwsAccessKey() throws Exception {
        Path file = tempDir.resolve("creds.properties");
        Files.writeString(file, "aws.key=AKIAIOSFODNN7EXAMPLE");

        List<Finding> findings = check.run(new ScanContext(ScanType.CODE, tempDir, null));

        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getTitle()).contains("AWS Access Key");
    }

    @Test
    void ignoresOrdinaryCode() throws Exception {
        Path file = tempDir.resolve("Normal.java");
        Files.writeString(file, "public class Normal { void run() { System.out.println(\"hello\"); } }");

        List<Finding> findings = check.run(new ScanContext(ScanType.CODE, tempDir, null));

        assertThat(findings).isEmpty();
    }

    @Test
    void ignoresFilesWithUnsupportedExtension() throws Exception {
        Path file = tempDir.resolve("secret.bin");
        Files.writeString(file, "sk_live_" + "x".repeat(40));

        List<Finding> findings = check.run(new ScanContext(ScanType.CODE, tempDir, null));

        assertThat(findings).isEmpty();
    }

    @Test
    void returnsEmptyListWhenSourceRootIsNull() throws Exception {
        List<Finding> findings = check.run(new ScanContext(ScanType.CODE, null, null));

        assertThat(findings).isEmpty();
    }
}