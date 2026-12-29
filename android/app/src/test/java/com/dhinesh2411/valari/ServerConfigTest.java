package com.dhinesh2411.valari;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.junit.Test;

public class ServerConfigTest {
    @Test
    public void normalizesBasicUrls() {
        assertEquals("https://valari.example.com", ServerConfig.normalizeUrl("  https://Valari.Example.COM/  "));
        assertEquals("http://192.168.1.20:8080", ServerConfig.normalizeUrl("http://192.168.1.20:8080/"));
        assertEquals("http://10.0.2.2:8080", ServerConfig.normalizeUrl("HTTP://10.0.2.2:8080"));
        assertEquals("https://valari.example.com:8443", ServerConfig.normalizeUrl("https://valari.example.com:8443"));
    }

    @Test
    public void handlesIpv6Hosts() {
        assertEquals("http://[::1]:8080", ServerConfig.normalizeUrl("http://[::1]:8080/"));
        assertTrue(ServerConfig.isSameOrigin("http://[::1]:8080", "http://[::1]:8080/api/me"));
        assertEquals("[::1]:8080", ServerConfig.hostLabel("http://[::1]:8080"));
    }

    @Test
    public void rejectsUnsafeOrMalformedUrls() {
        String[] bad = {
                null, "", "   ", "valari.example.com", "ftp://example.com",
                "https://user:pass@example.com", "https://example.com/path",
                "https://example.com?x=1", "https://example.com#frag",
                "https://example.com:99999", "https://", "https://exa mple.com"
        };
        for (String raw : bad) {
            try {
                ServerConfig.normalizeUrl(raw);
                fail("accepted invalid URL: " + raw);
            } catch (IllegalArgumentException expected) {
                // expected
            }
        }
    }

    @Test
    public void sameOriginChecksSchemeHostAndEffectivePort() {
        String base = "https://valari.example.com";
        assertTrue(ServerConfig.isSameOrigin(base, "https://valari.example.com/tasks/detail?id=1"));
        assertTrue(ServerConfig.isSameOrigin(base, "https://VALARI.example.com:443/api/me"));
        assertFalse(ServerConfig.isSameOrigin(base, "http://valari.example.com/"));
        assertFalse(ServerConfig.isSameOrigin(base, "https://evil.example.net/"));
        assertFalse(ServerConfig.isSameOrigin(base, "https://valari.example.com:8443/"));
        assertFalse(ServerConfig.isSameOrigin("http://example.com:8080", "http://example.com:9090/"));
        assertFalse(ServerConfig.isSameOrigin(base, "javascript:alert(1)"));
        assertFalse(ServerConfig.isSameOrigin(base, "not a url"));
        assertFalse(ServerConfig.isSameOrigin("", "https://example.com"));
    }

    @Test
    public void hostLabelAndFilenameSanitization() {
        assertEquals("valari.example.com", ServerConfig.hostLabel("https://valari.example.com/"));
        assertEquals("127.0.0.1:8080", ServerConfig.hostLabel("http://127.0.0.1:8080"));
        assertEquals("valari-download", DownloadBridge.sanitizeFilename("../../"));
        assertEquals("report_1.md", DownloadBridge.sanitizeFilename("..\\report:1.md"));
        assertEquals("application/octet-stream", DownloadBridge.sanitizeMime("text/html; charset=utf-8"));
        assertEquals("image/png", DownloadBridge.sanitizeMime("IMAGE/PNG"));
    }
}
