package io.floci.aws.services.cognito;

import io.floci.aws.core.common.AwsEndpoints;
import io.floci.aws.core.common.AwsPartitions;

import java.net.URI;
import java.util.Locale;
import java.util.Optional;

/**
 * Recognises the issuer URL AWS publishes for a Cognito user pool,
 * {@code https://cognito-idp.<region>.<dns-suffix>/<poolId>}, in every partition.
 *
 * <p>Callers verifying tokens against a Cognito pool issuer use this to identify the hosted pool
 * and verify against the pool this emulator owns rather than calling out to public AWS DNS.
 */
public final class CognitoAwsIssuer {

    private static final String HOST_LABEL = "cognito-idp.";

    private CognitoAwsIssuer() {
    }

    /**
     * The pool id in {@code issuer} when it is that pool's AWS issuer URL. Empty for any other
     * string, including Floci's own {@code <base-url>/<poolId>}.
     */
    public static Optional<String> poolId(String issuer) {
        if (issuer == null || issuer.isBlank()) {
            return Optional.empty();
        }
        URI uri;
        try {
            uri = URI.create(issuer);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
        if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null || uri.getHost().isBlank()
                || uri.getUserInfo() != null || uri.getPort() != -1
                || uri.getRawQuery() != null || uri.getFragment() != null) {
            return Optional.empty();
        }
        String region = regionOf(uri.getHost());
        if (region == null || AwsPartitions.forRegion(region).isEmpty()) {
            return Optional.empty();
        }
        if (!AwsEndpoints.host("cognito-idp", region).equalsIgnoreCase(uri.getHost())) {
            return Optional.empty();
        }
        String path = uri.getPath();
        if (path == null || path.length() < 2 || path.charAt(0) != '/') {
            return Optional.empty();
        }
        String poolId = path.substring(1);
        if (poolId.isBlank() || poolId.indexOf('/') >= 0) {
            return Optional.empty();
        }
        return Optional.of(poolId);
    }

    private static String regionOf(String host) {
        return AwsPartitions.stripKnownDnsSuffix(host.toLowerCase(Locale.ROOT))
                .map(AwsPartitions.DnsSuffixMatch::prefix)
                .filter(prefix -> prefix.startsWith(HOST_LABEL) && prefix.length() > HOST_LABEL.length())
                .map(prefix -> prefix.substring(HOST_LABEL.length()))
                .orElse(null);
    }
}
