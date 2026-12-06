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

class InsecureDeserializationCheckTest {

    @TempDir
    Path tempDir;

    private final InsecureDeserializationCheck check = new InsecureDeserializationCheck();

    @Test
    void detectsReadObjectCall() throws Exception {
        Path file = tempDir.resolve("SessionLoader.java");
        Files.writeString(file, """
                import java.io.ObjectInputStream;
                public class SessionLoader {
                    public Object load(ObjectInputStream in) throws Exception {
                        return in.readObject();
                    }
                }
                """);

        List<Finding> findings = check.run(new ScanContext(ScanType.CODE, tempDir, null));

        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getSeverity().name()).isEqualTo("HIGH");
    }

    @Test
    void ignoresUnrelatedMethodCalls() throws Exception {
        Path file = tempDir.resolve("Normal.java");
        Files.writeString(file, """
                public class Normal {
                    public String greet(String name) {
                        return "Hello, " + name;
                    }
                }
                """);

        List<Finding> findings = check.run(new ScanContext(ScanType.CODE, tempDir, null));

        assertThat(findings).isEmpty();
    }
}