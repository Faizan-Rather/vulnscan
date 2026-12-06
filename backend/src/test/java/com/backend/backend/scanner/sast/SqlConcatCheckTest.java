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

class SqlConcatCheckTest {

    @TempDir
    Path tempDir;

    private final SqlConcatCheck check = new SqlConcatCheck();

    @Test
    void detectsStringConcatenationInExecuteQuery() throws Exception {
        Path file = tempDir.resolve("Dao.java");
        Files.writeString(file, """
                import java.sql.*;
                public class Dao {
                    public void find(Connection conn, String name) throws SQLException {
                        Statement stmt = conn.createStatement();
                        stmt.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
                    }
                }
                """);

        List<Finding> findings = check.run(new ScanContext(ScanType.CODE, tempDir, null));

        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getTitle()).contains("string concatenation");
        assertThat(findings.get(0).getLineNumber()).isEqualTo(5);
    }

    @Test
    void ignoresPreparedStatementWithPlaceholder() throws Exception {
        Path file = tempDir.resolve("SafeDao.java");
        Files.writeString(file, """
                import java.sql.*;
                public class SafeDao {
                    public void find(Connection conn, String name) throws SQLException {
                        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
                        ps.setString(1, name);
                        ps.executeQuery();
                    }
                }
                """);

        List<Finding> findings = check.run(new ScanContext(ScanType.CODE, tempDir, null));

        assertThat(findings).isEmpty();
    }

    @Test
    void ignoresQueryWithNoVariables() throws Exception {
        Path file = tempDir.resolve("StaticDao.java");
        Files.writeString(file, """
                import java.sql.*;
                public class StaticDao {
                    public void countAll(Connection conn) throws SQLException {
                        Statement stmt = conn.createStatement();
                        stmt.executeQuery("SELECT COUNT(*) FROM users");
                    }
                }
                """);

        List<Finding> findings = check.run(new ScanContext(ScanType.CODE, tempDir, null));

        assertThat(findings).isEmpty();
    }
}