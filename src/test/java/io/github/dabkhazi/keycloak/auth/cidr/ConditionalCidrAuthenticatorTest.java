package io.github.dabkhazi.keycloak.auth.cidr;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.HashMap;
import java.util.Map;

import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MultivaluedHashMap;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.common.ClientConnection;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.AuthenticatorConfigModel;

public class ConditionalCidrAuthenticatorTest {

    private final ConditionalCidrAuthenticator authenticator = new ConditionalCidrAuthenticator();

    @Test
    public void matchesIpv4Cidr() {
        assertTrue(matchCondition("192.168.1.42", "10.0.0.0/8, 192.168.1.0/24", false));
        assertFalse(matchCondition("192.168.2.42", "10.0.0.0/8, 192.168.1.0/24", false));
    }

    @Test
    public void matchesIpv6Cidr() {
        assertTrue(matchCondition("2001:db8::42", "2001:db8::/32", false));
        assertFalse(matchCondition("2001:db9::42", "2001:db8::/32", false));
    }

    @Test
    public void usesFirstForwardedForTokenWhenRegexIsEmpty() throws Exception {
        assertEquals("203.0.113.10", extractIpFromHeaderValue("203.0.113.10, 10.1.2.3", "X-Forwarded-For", ""));
    }

    @Test
    public void extractsHeaderValueWithRegexGroup() throws Exception {
        assertEquals(
                "198.51.100.77",
                extractIpFromHeaderValue("user=abc;addr=198.51.100.77;proto=https", "X-Client-Address", "addr=([^;]+)"));
    }

    @Test
    public void resolvesSourceIpFromConfiguredHeader() throws Exception {
        MultivaluedHashMap<String, String> headers = new MultivaluedHashMap<>();
        headers.add("X-Forwarded-For", "203.0.113.10, 10.1.2.3");

        assertEquals("203.0.113.10", resolvedSourceIp(context(headers, "198.51.100.10"), "X-Forwarded-For", ""));
    }

    @Test
    public void fallsBackToRemoteAddressWhenHeaderIsMissing() throws Exception {
        MultivaluedHashMap<String, String> headers = new MultivaluedHashMap<>();

        assertEquals("198.51.100.10", resolvedSourceIp(context(headers, "198.51.100.10"), "X-Forwarded-For", ""));
    }

    @Test
    public void invalidCidrDoesNotMatch() {
        assertFalse(matchCondition("203.0.113.10", "bad-cidr", false));
        assertFalse(matchCondition("203.0.113.10", "203.0.113.0/33", false));
    }

    @Test
    public void negateInvertsFinalResult() throws Exception {
        assertTrue(negateResult(false, true));
        assertFalse(negateResult(true, true));
        assertTrue(negateResult(true, false));
    }

    @Test
    public void negateInvertsOnlyValidNonMatch() {
        assertTrue(matchCondition("203.0.113.10", "198.51.100.0/24", true));
    }

    @Test
    public void negateDoesNotInvertInvalidCidrFailure() {
        assertFalse(matchCondition("203.0.113.10", "bad-cidr", true));
        assertFalse(matchCondition("203.0.113.10", "203.0.113.0/33", true));
    }

    @Test
    public void negateDoesNotInvertEmptyCidrFailure() {
        assertFalse(matchCondition("203.0.113.10", "", true));
    }

    @Test
    public void negateDoesNotInvertSourceResolutionFailure() {
        assertFalse(matchCondition("localhost", "203.0.113.0/24", true));
    }

    @Test
    public void invalidHeaderRegexIsSourceResolutionFailure() {
        Map<String, String> config = config("198.51.100.0/24", true);
        config.put(ConditionalCidrAuthenticatorFactory.CONF_SOURCE_HEADER, "X-Client-Address");
        config.put(ConditionalCidrAuthenticatorFactory.CONF_HEADER_VALUE_REGEX, "[");

        MultivaluedHashMap<String, String> headers = new MultivaluedHashMap<>();
        headers.add("X-Client-Address", "addr=203.0.113.10");

        assertFalse(authenticator.matchCondition(context(headers, "198.51.100.10", config)));
    }

    @Test
    public void headerRegexMissIsSourceResolutionFailure() {
        Map<String, String> config = config("198.51.100.0/24", true);
        config.put(ConditionalCidrAuthenticatorFactory.CONF_SOURCE_HEADER, "X-Client-Address");
        config.put(ConditionalCidrAuthenticatorFactory.CONF_HEADER_VALUE_REGEX, "addr=([^;]+)");

        MultivaluedHashMap<String, String> headers = new MultivaluedHashMap<>();
        headers.add("X-Client-Address", "user=abc");

        assertFalse(authenticator.matchCondition(context(headers, "198.51.100.10", config)));
    }

    @Test
    public void normalizesBracketedRemoteAddress() throws Exception {
        assertEquals("2001:db8::42", normalizeIp("[2001:db8::42]"));
    }

    @Test
    public void rejectsHostnameSourceIp() throws Exception {
        assertUnknownHost("localhost");
        assertUnknownHost("example.com");
    }

    @Test
    public void parsesOnlyValidIpv4Literal() throws Exception {
        InetAddress address = parseIpLiteral("203.0.113.10");

        assertEquals("203.0.113.10", address.getHostAddress());
        assertUnknownHost("203.0.113");
        assertUnknownHost("203.0.113.999");
        assertUnknownHost("203.0.113.a");
    }

    private String extractIpFromHeaderValue(String headerValue, String headerName, String headerValueRegex) throws Exception {
        Object extraction = invoke(
                "extractIpFromHeaderValue",
                new Class<?>[]{String.class, String.class, String.class},
                headerValue,
                headerName,
                headerValueRegex);
        return (String) extraction.getClass().getDeclaredMethod("value").invoke(extraction);
    }

    private String resolvedSourceIp(AuthenticationFlowContext context, String headerName, String headerValueRegex) throws Exception {
        Object resolution = invoke(
                "resolveSourceIp",
                new Class<?>[]{AuthenticationFlowContext.class, String.class, String.class},
                context,
                headerName,
                headerValueRegex);
        return (String) resolution.getClass().getDeclaredMethod("sourceIp").invoke(resolution);
    }

    private boolean negateResult(boolean matched, boolean negate) throws Exception {
        return (Boolean) invoke("negateResult", new Class<?>[]{boolean.class, boolean.class}, matched, negate);
    }

    private boolean matchCondition(String remoteAddress, String cidrList, boolean negate) {
        MultivaluedHashMap<String, String> headers = new MultivaluedHashMap<>();
        return authenticator.matchCondition(context(headers, remoteAddress, config(cidrList, negate)));
    }

    private Map<String, String> config(String cidrList, boolean negate) {
        Map<String, String> config = new HashMap<>();
        config.put(ConditionalCidrAuthenticatorFactory.CONF_CIDR_LIST, cidrList);
        config.put(ConditionalCidrAuthenticatorFactory.CONF_NEGATE_RESULT, Boolean.toString(negate));
        return config;
    }

    private String normalizeIp(String candidate) throws Exception {
        return (String) invoke("normalizeIp", new Class<?>[]{String.class}, candidate);
    }

    private InetAddress parseIpLiteral(String candidate) throws Exception {
        return (InetAddress) invoke("parseIpLiteral", new Class<?>[]{String.class}, candidate);
    }

    private void assertUnknownHost(String candidate) throws Exception {
        try {
            parseIpLiteral(candidate);
        } catch (InvocationTargetException e) {
            assertTrue(e.getCause() instanceof UnknownHostException);
            return;
        }
        throw new AssertionError("Expected UnknownHostException for " + candidate);
    }

    private Object invoke(String methodName, Class<?>[] parameterTypes, Object... args) throws Exception {
        Method method = ConditionalCidrAuthenticator.class.getDeclaredMethod(methodName, parameterTypes);
        method.setAccessible(true);
        try {
            return method.invoke(authenticator, args);
        } catch (InvocationTargetException e) {
            throw e;
        }
    }

    private AuthenticationFlowContext context(MultivaluedHashMap<String, String> headers, String remoteAddress) {
        return context(headers, remoteAddress, null);
    }

    private AuthenticationFlowContext context(
            MultivaluedHashMap<String, String> headers,
            String remoteAddress,
            Map<String, String> configValues) {
        HttpHeaders httpHeaders = proxy(HttpHeaders.class, Map.of("getRequestHeaders", headers));
        HttpRequest request = proxy(HttpRequest.class, Map.of("getHttpHeaders", httpHeaders));
        ClientConnection connection = proxy(ClientConnection.class, Map.of("getRemoteAddr", remoteAddress));
        AuthenticatorConfigModel config = null;
        if (configValues != null) {
            config = new AuthenticatorConfigModel();
            config.setConfig(configValues);
        }

        Map<String, Object> methods = new HashMap<>();
        methods.put("getHttpRequest", request);
        methods.put("getConnection", connection);
        methods.put("getAuthenticatorConfig", config);
        return proxy(AuthenticationFlowContext.class, methods);
    }

    private <T> T proxy(Class<T> type, Map<String, Object> methods) {
        Object proxy = Proxy.newProxyInstance(
                type.getClassLoader(),
                new Class<?>[]{type},
                (instance, method, args) -> {
                    if (method.getDeclaringClass() == Object.class) {
                        return method.invoke(this, args);
                    }
                    if (methods.containsKey(method.getName())) {
                        return methods.get(method.getName());
                    }
                    return defaultValue(method.getReturnType());
                });
        return type.cast(proxy);
    }

    private Object defaultValue(Class<?> returnType) {
        if (!returnType.isPrimitive()) {
            return null;
        }
        if (returnType == boolean.class) {
            return false;
        }
        if (returnType == char.class) {
            return '\0';
        }
        return 0;
    }
}
