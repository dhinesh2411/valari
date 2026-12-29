package com.dhinesh2411.valari;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;

/** Pure helpers for validating and comparing Valari server URLs. */
public final class ServerConfig {
    private ServerConfig() {}

    public static final class InvalidServerUrlException extends IllegalArgumentException {
        public InvalidServerUrlException(String message) {
            super(message);
        }
    }

    /**
     * Normalizes a user-entered Valari root URL. The console uses root-relative
     * API paths, so a base path other than "/" is rejected; credentials, query and
     * fragment are rejected too. Scheme and host are lowercased and a trailing
     * slash is removed.
     */
    public static String normalizeUrl(String input) {
        if (input == null) {
            throw new InvalidServerUrlException("Enter the Valari server URL");
        }
        String raw = input.trim();
        if (raw.isEmpty()) {
            throw new InvalidServerUrlException("Enter the Valari server URL");
        }
        if (!raw.contains("://")) {
            throw new InvalidServerUrlException("Start the URL with http:// or https://");
        }
        URI uri;
        try {
            uri = new URI(raw);
        } catch (URISyntaxException e) {
            throw new InvalidServerUrlException("That is not a valid URL");
        }
        String scheme = uri.getScheme();
        if (scheme == null) {
            throw new InvalidServerUrlException("Start the URL with http:// or https://");
        }
        scheme = scheme.toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) {
            throw new InvalidServerUrlException("Only http:// and https:// servers are supported");
        }
        if (uri.getRawUserInfo() != null) {
            throw new InvalidServerUrlException("Do not include a username or password in the URL");
        }
        String host = uri.getHost();
        if (host == null || host.isEmpty()) {
            throw new InvalidServerUrlException("Enter a server hostname or IP address");
        }
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        host = host.toLowerCase(Locale.ROOT);
        if (host.isEmpty()) {
            throw new InvalidServerUrlException("Enter a server hostname or IP address");
        }
        int port = uri.getPort();
        if (port > 65535) {
            throw new InvalidServerUrlException("Port must be between 1 and 65535");
        }
        if (port == 0) {
            throw new InvalidServerUrlException("Port must be between 1 and 65535");
        }
        String path = uri.getRawPath();
        if (path != null && !path.isEmpty() && !path.equals("/")) {
            throw new InvalidServerUrlException("Use the server root URL without a path");
        }
        if (uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new InvalidServerUrlException("Remove the ?query or #fragment from the server URL");
        }
        StringBuilder out = new StringBuilder();
        out.append(scheme).append("://");
        if (host.contains(":")) {
            out.append('[').append(host).append(']');
        } else {
            out.append(host);
        }
        if (port > 0) {
            out.append(':').append(port);
        }
        return out.toString();
    }

    /** Reports whether candidate has the same scheme, host and effective port as base. */
    public static boolean isSameOrigin(String baseUrl, String candidate) {
        if (baseUrl == null || candidate == null) {
            return false;
        }
        try {
            URI base = new URI(baseUrl);
            URI other = new URI(candidate);
            if (base.getScheme() == null || other.getScheme() == null) {
                return false;
            }
            if (base.getHost() == null || other.getHost() == null) {
                return false;
            }
            return base.getScheme().equalsIgnoreCase(other.getScheme())
                    && stripBrackets(base.getHost()).equalsIgnoreCase(stripBrackets(other.getHost()))
                    && effectivePort(base) == effectivePort(other);
        } catch (URISyntaxException e) {
            return false;
        }
    }

    /** Host[:port] label for the action bar subtitle and error text. */
    public static String hostLabel(String normalizedUrl) {
        if (normalizedUrl == null || normalizedUrl.isEmpty()) {
            return "";
        }
        try {
            URI uri = new URI(normalizedUrl);
            String host = uri.getHost();
            if (host == null) {
                return normalizedUrl;
            }
            host = stripBrackets(host);
            if (host.contains(":")) {
                host = "[" + host + "]";
            }
            int port = uri.getPort();
            return port > 0 ? host + ":" + port : host;
        } catch (URISyntaxException e) {
            return normalizedUrl;
        }
    }

    private static String stripBrackets(String host) {
        if (host != null && host.startsWith("[") && host.endsWith("]")) {
            return host.substring(1, host.length() - 1);
        }
        return host;
    }

    private static int effectivePort(URI uri) {
        int port = uri.getPort();
        if (port > 0) {
            return port;
        }
        return "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
    }
}
