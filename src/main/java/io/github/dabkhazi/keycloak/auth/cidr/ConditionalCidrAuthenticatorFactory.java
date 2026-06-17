package io.github.dabkhazi.keycloak.auth.cidr;

import org.keycloak.Config;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

import java.util.List;

public class ConditionalCidrAuthenticatorFactory implements ConditionalAuthenticatorFactory {

    public static final String PROVIDER_ID = "conditional-source-cidr";

    public static final String CONF_CIDR_LIST = "cidr_list";
    public static final String CONF_SOURCE_HEADER = "source_header";
    public static final String CONF_HEADER_VALUE_REGEX = "header_value_regex";
    public static final String CONF_NEGATE_RESULT = "negate_result";

    private static final List<ProviderConfigProperty> CONFIG_PROPERTIES = ProviderConfigurationBuilder.create()
        .property()
            .name(CONF_CIDR_LIST)
            .label("Allowed CIDR list")
            .type(ProviderConfigProperty.TEXT_TYPE)
            .helpText("Comma, semicolon or newline separated CIDR list, for example: 10.0.0.0/8, 192.168.1.0/24, 2001:db8::/32")
            .add()
        .property()
            .name(CONF_SOURCE_HEADER)
            .label("Source IP header")
            .type(ProviderConfigProperty.STRING_TYPE)
            .helpText("Optional HTTP header to resolve source IP from, for example X-Forwarded-For or X-Real-IP. If empty, connection remote address is used.")
            .add()
        .property()
            .name(CONF_HEADER_VALUE_REGEX)
            .label("Header value regex")
            .type(ProviderConfigProperty.STRING_TYPE)
            .helpText("Optional regex used to extract IP from the header value. If the regex contains a capturing group, group(1) is used. If empty, the first comma-separated token is used.")
            .add()
        .property()
            .name(CONF_NEGATE_RESULT)
            .label("Negate result")
            .type(ProviderConfigProperty.BOOLEAN_TYPE)
            .defaultValue("false")
            .helpText("If enabled, the final result of the CIDR check is inverted.")
            .add()
        .build();

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return "Condition - Source CIDR";
    }

    @Override
    public String getReferenceCategory() {
        return "condition";
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return new AuthenticationExecutionModel.Requirement[]{
                AuthenticationExecutionModel.Requirement.REQUIRED,
                AuthenticationExecutionModel.Requirement.DISABLED
        };
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public String getHelpText() {
        return "Evaluates source IP against configured CIDR ranges using either a request header or the client remote address.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return CONFIG_PROPERTIES;
    }

    @Override
    public ConditionalCidrAuthenticator getSingleton() {
        return ConditionalCidrAuthenticator.SINGLETON;
    }

    @Override
    public void init(Config.Scope config) {
        // no-op
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // no-op
    }

    @Override
    public void close() {
        // no-op
    }
}