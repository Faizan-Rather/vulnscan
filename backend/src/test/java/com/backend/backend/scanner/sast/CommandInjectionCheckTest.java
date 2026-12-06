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

class CommandInjectionCheckTest {

    @TempDir
    Path tempDir;

    private final CommandInjectionCheck check = new CommandInjectionCheck();

    @Test
    void detectsRuntimeExecWithConcatenation() throws Exception {
        Path file = tempDir.resolve("NetworkTool.java");
        Files.writeString(file, """
                public class NetworkTool {
                    public void ping(String host) throws Exception {
                        Runtime.getRuntime().exec("ping -c 1 " + host);
                    }
                }
                """);

        List<Finding> findings = check.run(new ScanContext(ScanType.CODE, tempDir, null));

        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getSeverity().name()).isEqualTo("CRITICAL");
    }

    @Test
    void ignoresProcessBuilderArrayForm() throws Exception {
        Path file = tempDir.resolve("SafeTool.java");
        Files.writeString(file, """
                public class SafeTool {
                    public void ping(String host) throws Exception {
                        ProcessBuilder pb = new ProcessBuilder("ping", "-c", "1", host);
                        pb.start();
                    }
                }
                """);

        List<Finding> findings = check.run(new ScanContext(ScanType.CODE, tempDir, null));

        assertThat(findings).isEmpty();
    }

    @Test
    void detectsProcessBuilderWithConcatenatedArgument() throws Exception {
        Path file = tempDir.resolve("BadTool.java");
        Files.writeString(file, """
                public class BadTool {
                    public void run(String userInput) throws Exception {
                        ProcessBuilder pb = new ProcessBuilder("sh", "-c", "echo " + userInput);
                        pb.start();
                    }
                }
                """);

        List<Finding> findings = check.run(new ScanContext(ScanType.CODE, tempDir, null));

        assertThat(findings).hasSize(1);
    }
}