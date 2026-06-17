package io.github.dabkhazi.keycloak.auth.cidr;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import jakarta.ws.rs.core.MultivaluedMap;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Conditional authenticator that resolves a client/source IP address and checks whether it belongs
 * to one of configured CIDR ranges. It can optionally read IP from a configured HTTP header
 * (useful behind reverse proxies) and can negate the final result.
 */
public class ConditionalCidrAuthenticator implements ConditionalAuthenticator {

    private static final Logger LOG = Logger.getLogger(ConditionalCidrAuthenticator.class);
    private final ConcurrentHashMap<String, PatternHolder> patternCache = new ConcurrentHashMap<>();

    public static final ConditionalCidrAuthenticator SINGLETON = new ConditionalCidrAuthenticator();

    @Override
    public boolean matchCondition(AuthenticationFlowContext context) {
        AuthenticatorConfigModel config = context.getAuthenticatorConfig();
        if (config == null || config.getConfig() == null) {
            LOG.debug("Authenticator config is missing, condition returns false");
            return false;
        }
        String cidrList = config.getConfig().get(ConditionalCidrAuthenticatorFactory.CONF_CIDR_LIST);
        String headerName = config.getConfig().get(ConditionalCidrAuthenticatorFactory.CONF_SOURCE_HEADER);
        String headerValueRegex = config.getConfig().get(ConditionalCidrAuthenticatorFactory.CONF_HEADER_VALUE_REGEX);
        boolean negate = Boolean.parseBoolean(config.getConfig().get(ConditionalCidrAuthenticatorFactory.CONF_NEGATE_RESULT));

        if (cidrList == null || cidrList.isBlank()) {
            LOG.warn("CIDR list is empty for ConditionalCidrAuthenticator; condition will evaluate to false");
            return false;
        }

        SourceIpResolution sourceIpResolution = resolveSourceIp(context, headerName, headerValueRegex);
        if (sourceIpResolution.failed()) {
            LOG.debug("Unable to resolve source IP; condition will evaluate to false");
            return false;
        }

        String sourceIp = sourceIpResolution.sourceIp();
        CidrEvaluation evaluation = evaluateCidrs(sourceIp, cidrList);
        if (evaluation == CidrEvaluation.FAILURE) {
            LOG.debugf("ConditionalCidrAuthenticator failed to evaluate sourceIp=%s; condition returns false", sourceIp);
            return false;
        }

        boolean matched = evaluation == CidrEvaluation.MATCH;
        LOG.debugf("ConditionalCidrAuthenticator evaluated sourceIp=%s matched=%s negate=%s", sourceIp, matched, negate);
        return negateResult(matched, negate);
    }

    private SourceIpResolution resolveSourceIp(AuthenticationFlowContext context, String headerName, String headerValueRegex) {
        HttpRequest request = context.getHttpRequest();
        if (request == null) {
            return SourceIpResolution.failure();
        }

        if (headerName != null && !headerName.isBlank()) {
            String headerValue = firstHeaderValue(request.getHttpHeaders().getRequestHeaders(), headerName);
            if (headerValue != null && !headerValue.isBlank()) {
                HeaderExtraction extraction = extractIpFromHeaderValue(headerValue, headerName, headerValueRegex);
                if (extraction.failed()) {
                    return SourceIpResolution.failure();
                }
                return SourceIpResolution.of(normalizeIp(extraction.value()));
            }
        }

        String remoteAddr = context.getConnection() != null ? context.getConnection().getRemoteAddr() : null;
        return SourceIpResolution.of(normalizeIp(remoteAddr));
    }

    private String firstHeaderValue(MultivaluedMap<String, String> headers, String targetHeaderName) {
        if (headers == null || targetHeaderName == null) {
            return null;
        }

        for (String key : headers.keySet()) {
            if (key != null && key.equalsIgnoreCase(targetHeaderName)) {
                List<String> values = headers.get(key);
                if (values == null || values.isEmpty()) {
                    return null;
                }
                for (String value : values) {
                    if (value != null && !value.isBlank()) {
                        return value;
                    }
                }
            }
        }
        return null;
    }

    private HeaderExtraction extractIpFromHeaderValue(String headerValue, String headerName, String headerValueRegex) {
        if (headerValue == null) {
            return HeaderExtraction.failure();
        }

        if (headerValueRegex != null && !headerValueRegex.isBlank()) {
            PatternHolder holder = getOrCompilePattern(headerName, headerValueRegex);
            if (!holder.valid) {
                return HeaderExtraction.failure();
            }
            Matcher matcher = holder.pattern.matcher(headerValue);
            if (matcher.find()) {
                if (matcher.groupCount() >= 1) {
                    return HeaderExtraction.of(matcher.group(1));
                }
                return HeaderExtraction.of(matcher.group());
            }
            return HeaderExtraction.failure();
        }

        int commaIndex = headerValue.indexOf(',');
        String candidate = commaIndex >= 0 ? headerValue.substring(0, commaIndex) : headerValue;
        return HeaderExtraction.of(candidate != null ? candidate.trim() : null);
    }

    private String normalizeIp(String candidate) {
        if (candidate == null) {
            return null;
        }

        String normalized = candidate.trim();
        if (normalized.startsWith("[") && normalized.endsWith("]")) {
            normalized = normalized.substring(1, normalized.length() - 1);
        }

        int zoneIndex = normalized.indexOf('%');
        if (zoneIndex > 0) {
            normalized = normalized.substring(0, zoneIndex);
        }

        return normalized;
    }

    private CidrEvaluation evaluateCidrs(String sourceIp, String cidrList) {
        List<String> cidrs = splitCidrs(cidrList);
        if (cidrs.isEmpty()) {
            LOG.warn("CIDR list contains no valid entries after splitting");
            return CidrEvaluation.FAILURE;
        }

        InetAddress sourceAddress;
        try {
            sourceAddress = parseIpLiteral(sourceIp);
        } catch (UnknownHostException e) {
            LOG.warnf(e, "Cannot parse sourceIp='%s' as an IP literal", sourceIp);
            return CidrEvaluation.FAILURE;
        }

        for (String cidr : cidrs) {
            CidrEvaluation evaluation = matchesCidr(sourceAddress, cidr);
            if (evaluation == CidrEvaluation.FAILURE || evaluation == CidrEvaluation.MATCH) {
                return evaluation;
            }
        }
        return CidrEvaluation.NO_MATCH;
    }

    private List<String> splitCidrs(String cidrList) {
        if (cidrList == null || cidrList.isBlank()) {
            return Collections.emptyList();
        }

        String[] tokens = cidrList.split("[\\r\\n,;]+");
        List<String> result = new ArrayList<>();
        for (String token : tokens) {
            if (token != null && !token.isBlank()) {
                result.add(token.trim());
            }
        }
        return result;
    }

    private CidrEvaluation matchesCidr(InetAddress sourceAddress, String cidr) {
        try {
            String[] parts = cidr.split("/");
            if (parts.length != 2) {
                LOG.warnf("Invalid CIDR entry '%s'; expected address/prefix", cidr);
                return CidrEvaluation.FAILURE;
            }

            InetAddress networkAddress = parseIpLiteral(parts[0].trim());
            int prefixLength = Integer.parseInt(parts[1].trim());

            byte[] sourceBytes = sourceAddress.getAddress();
            byte[] networkBytes = networkAddress.getAddress();
            if (sourceBytes.length != networkBytes.length) {
                return CidrEvaluation.NO_MATCH;
            }

            int totalBits = sourceBytes.length * 8;
            if (prefixLength < 0 || prefixLength > totalBits) {
                LOG.warnf("Invalid CIDR prefix '%s' for '%s'", prefixLength, cidr);
                return CidrEvaluation.FAILURE;
            }

            BigInteger sourceInt = new BigInteger(1, sourceBytes);
            BigInteger networkInt = new BigInteger(1, networkBytes);
            BigInteger mask = prefixLength == 0
                    ? BigInteger.ZERO
                    : BigInteger.ONE.shiftLeft(totalBits).subtract(BigInteger.ONE)
                        .shiftRight(totalBits - prefixLength)
                        .shiftLeft(totalBits - prefixLength);

            return sourceInt.and(mask).equals(networkInt.and(mask))
                    ? CidrEvaluation.MATCH
                    : CidrEvaluation.NO_MATCH;
        } catch (UnknownHostException | NumberFormatException e) {
            LOG.warnf(e, "Cannot evaluate cidr='%s'", cidr);
            return CidrEvaluation.FAILURE;
        }
    }

    private InetAddress parseIpLiteral(String candidate) throws UnknownHostException {
        String normalized = normalizeIp(candidate);
        if (normalized == null || normalized.isBlank()) {
            throw new UnknownHostException("IP address is empty");
        }

        if (normalized.indexOf(':') >= 0) {
            return InetAddress.getByName(normalized);
        }

        if (normalized.indexOf('.') >= 0) {
            return InetAddress.getByAddress(parseIpv4Literal(normalized));
        }

        throw new UnknownHostException("Not an IP address literal: " + candidate);
    }

    private byte[] parseIpv4Literal(String candidate) throws UnknownHostException {
        String[] tokens = candidate.split("\\.", -1);
        if (tokens.length != 4) {
            throw new UnknownHostException("Invalid IPv4 address: " + candidate);
        }

        byte[] bytes = new byte[4];
        for (int i = 0; i < tokens.length; i++) {
            String token = tokens[i];
            if (token.isEmpty() || token.length() > 3) {
                throw new UnknownHostException("Invalid IPv4 address: " + candidate);
            }
            int value = 0;
            for (int j = 0; j < token.length(); j++) {
                char ch = token.charAt(j);
                if (ch < '0' || ch > '9') {
                    throw new UnknownHostException("Invalid IPv4 address: " + candidate);
                }
                value = value * 10 + (ch - '0');
            }
            if (value > 255) {
                throw new UnknownHostException("Invalid IPv4 address: " + candidate);
            }
            bytes[i] = (byte) value;
        }

        return bytes;
    }

    private boolean negateResult(boolean matched, boolean negate) {
        return negate ? !matched : matched;
    }

    private enum CidrEvaluation {
        MATCH,
        NO_MATCH,
        FAILURE
    }

    private record SourceIpResolution(String sourceIp, boolean failed) {
        static SourceIpResolution of(String sourceIp) {
            return sourceIp == null || sourceIp.isBlank()
                    ? failure()
                    : new SourceIpResolution(sourceIp, false);
        }

        static SourceIpResolution failure() {
            return new SourceIpResolution(null, true);
        }
    }

    private record HeaderExtraction(String value, boolean failed) {
        static HeaderExtraction of(String value) {
            return value == null || value.isBlank()
                    ? failure()
                    : new HeaderExtraction(value, false);
        }

        static HeaderExtraction failure() {
            return new HeaderExtraction(null, true);
        }
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        // no-op, conditional authenticators only evaluate matchCondition
    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
        // no-op
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        // no-op, conditional authenticators are not interactive authenticators
    }

    @Override
    public void close() {
        // no-op
    }

    private PatternHolder getOrCompilePattern(String headerName, String headerRegex) {
        if (headerRegex == null) {
            return PatternHolder.invalid();
        }

        return patternCache.computeIfAbsent(headerRegex, regex -> {
            try {
                return PatternHolder.valid(Pattern.compile(regex));
            } catch (PatternSyntaxException ex) {
                LOG.warnf(ex, "Invalid regex configured for header '%s': %s", headerName, regex);
                return PatternHolder.invalid();
            }
        });
    }

    private static final class PatternHolder {
        private final Pattern pattern;
        private final boolean valid;

        private PatternHolder(Pattern pattern, boolean valid) {
            this.pattern = pattern;
            this.valid = valid;
        }

        static PatternHolder valid(Pattern pattern) {
            return new PatternHolder(pattern, true);
        }

        static PatternHolder invalid() {
            return new PatternHolder(null, false);
        }
    }
}
