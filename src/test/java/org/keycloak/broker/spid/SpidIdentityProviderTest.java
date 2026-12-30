package org.keycloak.broker.spid;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.broker.provider.AuthenticationRequest;
import org.keycloak.broker.provider.util.IdentityBrokerState;
import org.keycloak.broker.saml.SAMLIdentityProvider;
import org.keycloak.broker.saml.SAMLIdentityProviderConfig;
import org.keycloak.dom.saml.v2.protocol.AuthnRequestType;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.protocol.LoginProtocol;
import org.keycloak.protocol.saml.preprocessor.SamlAuthenticationPreprocessor;
import org.keycloak.saml.validators.DestinationValidator;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.util.HashMap;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.RETURNS_SELF;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SpidIdentityProviderTest {

    private static final String ENTITY_ID = "https://sp.example.org";

    private final KeycloakSession session = mock(KeycloakSession.class);
    private final AuthenticationSessionModel authSession = mock(AuthenticationSessionModel.class);
    private final Map<String, String> clientNotes = new HashMap<>();

    /** The last request sent, as left by {@link SpidSamlAuthenticationPreprocessor}. */
    private AuthnRequestType sentRequest;

    @BeforeEach
    void setUp() {
        when(authSession.getClientNote(anyString())).thenAnswer(i -> clientNotes.get(i.<String>getArgument(0)));
        doAnswer(i -> clientNotes.put(i.getArgument(0), i.getArgument(1)))
                .when(authSession).setClientNote(anyString(), any());
        doAnswer(i -> clientNotes.remove(i.<String>getArgument(0))).when(authSession).removeClientNote(anyString());

        SamlAuthenticationPreprocessor preprocessor = new SpidSamlAuthenticationPreprocessor() {
            @Override
            public AuthnRequestType beforeSendingLoginRequest(AuthnRequestType authnRequest,
                                                              AuthenticationSessionModel authSession) {
                sentRequest = super.beforeSendingLoginRequest(authnRequest, authSession);
                return sentRequest;
            }
        };
        KeycloakSessionFactory sessionFactory = mock(KeycloakSessionFactory.class);
        when(sessionFactory.getProviderFactoriesStream(SamlAuthenticationPreprocessor.class))
                .thenAnswer(i -> Stream.of(preprocessor));
        when(session.getKeycloakSessionFactory()).thenReturn(sessionFactory);
        when(session.getProvider(eq(LoginProtocol.class), nullable(String.class))).thenReturn(mock(LoginProtocol.class));
        LoginFormsProvider forms = mock(LoginFormsProvider.class, RETURNS_SELF);
        when(session.getProvider(LoginFormsProvider.class)).thenReturn(forms);
    }

    @Test
    void spidRequestCarriesTheSpidAttributes() {
        spidProvider().performLogin(request());

        assertEquals(ENTITY_ID, sentRequest.getIssuer().getNameQualifier());
        assertNotNull(sentRequest.getIssuer().getFormat());
        assertEquals(ENTITY_ID, sentRequest.getNameIDPolicy().getSPNameQualifier());
        assertNotNull(clientNotes.get(SpidIdentityProvider.SPID_REQUEST_ISSUE_INSTANT));
    }

    @Test
    void anotherProviderChosenAfterSpidInTheSameSessionIsNotAffected() {
        spidProvider().performLogin(request());

        new SAMLIdentityProvider(session, configure(new SAMLIdentityProviderConfig()),
                DestinationValidator.forProtocolMap(null)).performLogin(request());

        assertNull(sentRequest.getIssuer().getNameQualifier());
        assertNull(sentRequest.getIssuer().getFormat());
        assertNull(sentRequest.getNameIDPolicy().getSPNameQualifier());
    }

    private SpidIdentityProvider spidProvider() {
        return new SpidIdentityProvider(session, configure(new SpidIdentityProviderConfig()),
                DestinationValidator.forProtocolMap(null));
    }

    private static <C extends SAMLIdentityProviderConfig> C configure(C config) {
        config.setEntityId(ENTITY_ID);
        config.setSingleSignOnServiceUrl("https://idp.example.org/sso");
        config.setPostBindingAuthnRequest(true);
        return config;
    }

    private AuthenticationRequest request() {
        return new AuthenticationRequest(session, mock(RealmModel.class), authSession, null, null,
                IdentityBrokerState.encoded("state", mock(RealmModel.class)), "https://sp.example.org/broker/endpoint");
    }
}
