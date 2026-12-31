package com.lightwell.cxf.hello;

import java.util.List;

import org.apache.cxf.rs.security.oauth2.common.Client;
import org.apache.cxf.rs.security.oauth2.grants.code.AuthorizationCodeRegistration;
import org.apache.cxf.rs.security.oauth2.grants.code.ServerAuthorizationCodeGrant;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class AuditedCodeDataProviderAuditTest {

    private Client client;
    private AuditedCodeDataProvider provider;

    @BeforeEach
    void setUp() {
        client = new Client("hello-world-client", "hello-world-secret", true);
        client.setRedirectUris(List.of("http://localhost:8080/callback"));
        client.setAllowedGrantTypes(List.of("authorization_code"));
        client.setRegisteredScopes(List.of("read"));
        provider = new AuditedCodeDataProvider();
        provider.setClients(List.of(client));
        provider.init();
    }

    @Test
    void aRedemptionIsRecordedInTheAuditTrailAndNotServedTwice() throws Exception {
        AuthorizationCodeRegistration registration = new AuthorizationCodeRegistration();
        registration.setClient(client);
        registration.setRedirectUri("http://localhost:8080/callback");
        registration.setRequestedScope(List.of("read"));
        registration.setApprovedScope(List.of("read"));

        ServerAuthorizationCodeGrant issued = provider.createCodeGrant(registration);
        String code = issued.getCode();

        ServerAuthorizationCodeGrant first = provider.removeCodeGrant(code);
        assertThat(first).isNotNull();
        assertThat(provider.auditedCodeCount()).isEqualTo(1);

        ServerAuthorizationCodeGrant second = provider.removeCodeGrant(code);
        assertThat(second).isNull();
        assertThat(provider.auditedCodeCount()).isEqualTo(1);
    }
}
