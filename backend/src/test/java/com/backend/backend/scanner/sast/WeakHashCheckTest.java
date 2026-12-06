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

class WeakHashCheckTest {

    @TempDir
    Path tempDir;

    private final WeakHashCheck check = new WeakHashCheck();

    @Test
    void detectsMd5() throws Exception {
        Path file = tempDir.resolve("Hasher.java");
        Files.writeString(file, """
                import java.security.MessageDigest;
                public class Hasher {
                    public void hash() throws Exception {
                        MessageDigest md = MessageDigest.getInstance("MD5");
                    }
                }
                """);

        List<Finding> findings = check.run(new ScanContext(ScanType.CODE, tempDir, null));

        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getTitle()).contains("MD5");
    }

    @Test
    void detectsSha1() throws Exception {
        Path file = tempDir.resolve("Hasher2.java");
        Files.writeString(file, """
                import java.security.MessageDigest;
                public class Hasher2 {
                    public void hash() throws Exception {
                        MessageDigest md = MessageDigest.getInstance("SHA-1");
                    }
                }
                """);

        List<Finding> findings = check.run(new ScanContext(ScanType.CODE, tempDir, null));

        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getTitle()).contains("SHA-1");
    }

    @Test
    void ignoresSha256() throws Exception {
        Path file = tempDir.resolve("SafeHasher.java");
        Files.writeString(file, """
                import java.security.MessageDigest;
                public class SafeHasher {
                    public void hash() throws Exception {
                        MessageDigest md = MessageDigest.getInstance("SHA-256");
                    }
                }
                """);

        List<Finding> findings = check.run(new ScanContext(ScanType.CODE, tempDir, null));

        assertThat(findings).isEmpty();
    }
}