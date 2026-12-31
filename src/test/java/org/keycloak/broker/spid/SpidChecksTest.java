package org.keycloak.broker.spid;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.dom.saml.v2.protocol.AuthnContextComparisonType;
import org.w3c.dom.Element;
import org.xml.sax.InputSource;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.StringReader;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class SpidChecksTest {

    private SpidChecks spidChecks;

    @BeforeEach
    void setUp() {
        spidChecks = new SpidChecks(new SpidIdentityProviderConfig());
    }

    @Test
    void validateGrantedAttributeAuthority_shouldPassWhenExtensionsIsMissing() throws Exception {
        assertNull(spidChecks.validateGrantedAttributeAuthority(parseResponseElement("")));
    }

    @Test
    void validateGrantedAttributeAuthority_shouldFailWhenGrantTokenIsMissing() throws Exception {
        String extensionsXml = "<samlp:Extensions>"
            + "<spid:GrantedAttributeAuthority xmlns:spid=\"https://spid.gov.it/saml-extensions\"/>"
            + "</samlp:Extensions>";

        assertEquals(
            "SpidSamlCheck_MissingGrantToken",
            spidChecks.validateGrantedAttributeAuthority(parseResponseElement(extensionsXml))
        );
    }

    @Test
    void validateGrantedAttributeAuthority_shouldFailWhenGrantTokenDestinationIsMissing() throws Exception {
        String extensionsXml = "<samlp:Extensions>"
            + "<spid:GrantedAttributeAuthority xmlns:spid=\"https://spid.gov.it/saml-extensions\">"
            + "<spid:GrantToken>token</spid:GrantToken>"
            + "</spid:GrantedAttributeAuthority>"
            + "</samlp:Extensions>";

        assertEquals(
            "SpidSamlCheck_MissingGrantTokenDestination",
            spidChecks.validateGrantedAttributeAuthority(parseResponseElement(extensionsXml))
        );
    }

    @Test
    void validateGrantedAttributeAuthority_shouldFailWhenGrantTokenDestinationIsEmpty() throws Exception {
        String extensionsXml = "<samlp:Extensions>"
            + "<spid:GrantedAttributeAuthority xmlns:spid=\"https://spid.gov.it/saml-extensions\">"
            + "<spid:GrantToken Destination=\"  \">token</spid:GrantToken>"
            + "</spid:GrantedAttributeAuthority>"
            + "</samlp:Extensions>";

        assertEquals(
            "SpidSamlCheck_EmptyGrantTokenDestination",
            spidChecks.validateGrantedAttributeAuthority(parseResponseElement(extensionsXml))
        );
    }

    @Test
    void validateGrantedAttributeAuthority_shouldPassWhenGrantTokenDestinationIsValid() throws Exception {
        String extensionsXml = "<samlp:Extensions>"
            + "<spid:GrantedAttributeAuthority xmlns:spid=\"https://spid.gov.it/saml-extensions\">"
            + "<spid:GrantToken Destination=\"https://sp.example.it/auth/realms/test/broker/spid/endpoint\">token</spid:GrantToken>"
            + "</spid:GrantedAttributeAuthority>"
            + "</samlp:Extensions>";

        assertNull(spidChecks.validateGrantedAttributeAuthority(parseResponseElement(extensionsXml)));
    }

    @Test
    void verifySpidResponse_shouldPassWhenLevelIsEqualAndComparisonIsMinimum() throws Exception {
        assertNull(verifyResponseLevel(AuthnContextComparisonType.MINIMUM, "SpidL2", "SpidL2"));
    }

    @Test
    void verifySpidResponse_shouldPassWhenLevelIsHigherAndComparisonIsBetter() throws Exception {
        assertNull(verifyResponseLevel(AuthnContextComparisonType.BETTER, "SpidL1", "SpidL2"));
    }

    @Test
    void verifySpidResponse_shouldPassWhenLevelIsHigherAndComparisonIsExact() throws Exception {
        assertNull(verifyResponseLevel(AuthnContextComparisonType.EXACT, "SpidL1", "SpidL2"));
    }

    @Test
    void verifySpidResponse_shouldPassWhenLevelIsHigherAndComparisonIsMaximum() throws Exception {
        assertNull(verifyResponseLevel(AuthnContextComparisonType.MAXIMUM, "SpidL2", "SpidL3"));
    }

    @Test
    void verifySpidResponse_shouldPassWhenLevelIsLowerAndComparisonIsMaximum() throws Exception {
        assertNull(verifyResponseLevel(AuthnContextComparisonType.MAXIMUM, "SpidL2", "SpidL1"));
    }

    @Test
    void verifySpidResponse_shouldFailWhenLevelIsLowerAndComparisonIsExact() throws Exception {
        assertEquals(
            "SpidSamlCheck_nr94",
            verifyResponseLevel(AuthnContextComparisonType.EXACT, "SpidL2", "SpidL1")
        );
    }

    @Test
    void verifySpidResponse_shouldFailWhenLevelIsLowerAndComparisonIsMinimum() throws Exception {
        assertEquals(
            "SpidSamlCheck_nr94",
            verifyResponseLevel(AuthnContextComparisonType.MINIMUM, "SpidL2", "SpidL1")
        );
    }

    @Test
    void verifySpidResponse_shouldFailWhenLevelIsEqualAndComparisonIsBetter() throws Exception {
        assertEquals(
            "SpidSamlCheck_nr95",
            verifyResponseLevel(AuthnContextComparisonType.BETTER, "SpidL2", "SpidL2")
        );
    }

    @Test
    void verifySpidResponse_shouldFailWhenLevelIsLowerAndComparisonIsBetter() throws Exception {
        assertEquals(
            "SpidSamlCheck_nr94",
            verifyResponseLevel(AuthnContextComparisonType.BETTER, "SpidL2", "SpidL1")
        );
    }

    @Test
    void verifySpidResponse_shouldPassWhenLoginTakesMoreThanThreeMinutes() throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        assertNull(verifyResponseInstants(now.minus(10, ChronoUnit.MINUTES), now, now));
    }

    @Test
    void verifySpidResponse_shouldPassWhenIdpClockIsSlightlyAhead() throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Instant ahead = now.plus(1, ChronoUnit.MINUTES);
        assertNull(verifyResponseInstants(now, ahead, ahead));
    }

    @Test
    void verifySpidResponse_shouldFailWhenResponseIsIssuedInTheFuture() throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        assertEquals("SpidSamlCheck_nr15", verifyResponseInstants(now, now.plus(5, ChronoUnit.MINUTES), now));
    }

    @Test
    void verifySpidResponse_shouldFailWhenAssertionIsIssuedInTheFuture() throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        assertEquals("SpidSamlCheck_nr40", verifyResponseInstants(now, now, now.plus(5, ChronoUnit.MINUTES)));
    }

    @Test
    void verifySpidResponse_shouldFailWhenIssuedBeforeTheRequest() throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Instant before = now.minus(1, ChronoUnit.MINUTES);
        assertEquals("SpidSamlCheck_nr14", verifyResponseInstants(now, before, now));
        assertEquals("SpidSamlCheck_nr39", verifyResponseInstants(now, now, before));
    }

    @Test
    void verifySpidResponse_shouldPassWhenIdpClockIsBehindWithinAllowedClockSkew() throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Instant behind = now.minus(2, ChronoUnit.SECONDS);
        assertNull(verifyResponseInstants(now, behind, behind, 5));
    }

    @Test
    void verifySpidResponse_shouldFailWhenIssuedBeforeTheRequestBeyondAllowedClockSkew() throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Instant before = now.minus(1, ChronoUnit.MINUTES);
        assertEquals("SpidSamlCheck_nr14", verifyResponseInstants(now, before, now, 5));
        assertEquals("SpidSamlCheck_nr39", verifyResponseInstants(now, now, before, 5));
    }

    private String verifyResponseLevel(AuthnContextComparisonType comparison,
                                       String requestedLevel, String responseLevel) throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        return verifyResponse(comparison, requestedLevel, responseLevel, now, now, now, 0);
    }

    private String verifyResponseInstants(Instant requestInstant, Instant responseInstant,
                                          Instant assertionInstant) throws Exception {
        return verifyResponseInstants(requestInstant, responseInstant, assertionInstant, 0);
    }

    private String verifyResponseInstants(Instant requestInstant, Instant responseInstant,
                                          Instant assertionInstant, int allowedClockSkew) throws Exception {
        return verifyResponse(AuthnContextComparisonType.MINIMUM, "SpidL2", "SpidL2",
            requestInstant, responseInstant, assertionInstant, allowedClockSkew);
    }

    private String verifyResponse(AuthnContextComparisonType comparison,
                                  String requestedLevel, String responseLevel,
                                  Instant requestInstant, Instant responseInstant,
                                  Instant assertionInstant, int allowedClockSkew) throws Exception {
        String idpEntityId = "https://idp.example.it";
        String destination = "https://sp.example.it/auth/realms/test/broker/spid/endpoint";
        String requestId = "_request";
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        String entityFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity";

        SpidIdentityProviderConfig config = new SpidIdentityProviderConfig();
        config.setAuthnContextComparisonType(comparison);
        config.setAuthnContextClassRefs("[\"https://www.spid.gov.it/" + requestedLevel + "\"]");
        config.setAllowedClockSkew(allowedClockSkew);

        String assertionXml = "<saml:Assertion ID=\"_assertion\" IssueInstant=\"" + assertionInstant + "\">"
            + "<saml:Issuer Format=\"" + entityFormat + "\">" + idpEntityId + "</saml:Issuer>"
            + "<saml:Subject>"
            + "<saml:NameID Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:transient\""
            + " NameQualifier=\"" + idpEntityId + "\">_name</saml:NameID>"
            + "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">"
            + "<saml:SubjectConfirmationData InResponseTo=\"" + requestId + "\""
            + " NotOnOrAfter=\"" + now.plus(5, ChronoUnit.MINUTES) + "\" Recipient=\"" + destination + "\"/>"
            + "</saml:SubjectConfirmation>"
            + "</saml:Subject>"
            + "<saml:Conditions NotBefore=\"" + now + "\" NotOnOrAfter=\"" + now.plus(5, ChronoUnit.MINUTES) + "\">"
            + "<saml:AudienceRestriction><saml:Audience>https://sp.example.it</saml:Audience></saml:AudienceRestriction>"
            + "</saml:Conditions>"
            + "<saml:AuthnStatement AuthnInstant=\"" + now + "\">"
            + "<saml:AuthnContext><saml:AuthnContextClassRef>https://www.spid.gov.it/" + responseLevel
            + "</saml:AuthnContextClassRef></saml:AuthnContext>"
            + "</saml:AuthnStatement>"
            + "</saml:Assertion>";
        String responseXml = "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\""
            + " xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\""
            + " ID=\"_response\" IssueInstant=\"" + responseInstant + "\" InResponseTo=\"" + requestId + "\""
            + " Destination=\"" + destination + "\">"
            + "<saml:Issuer Format=\"" + entityFormat + "\">" + idpEntityId + "</saml:Issuer>"
            + assertionXml
            + "</samlp:Response>";

        Element responseElement = parse(responseXml);
        Element assertionElement = (Element) responseElement
            .getElementsByTagNameNS("urn:oasis:names:tc:SAML:2.0:assertion", "Assertion").item(0);
        return new SpidChecks(config)
            .verifySpidResponse(responseElement, assertionElement, requestId, requestInstant.toString(), idpEntityId);
    }

    private Element parseResponseElement(String responseChildrenXml) throws Exception {
        String responseXml = "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\">"
            + responseChildrenXml
            + "</samlp:Response>";
        return parse(responseXml);
    }

    private Element parse(String xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        return factory.newDocumentBuilder()
            .parse(new InputSource(new StringReader(xml)))
            .getDocumentElement();
    }
}
