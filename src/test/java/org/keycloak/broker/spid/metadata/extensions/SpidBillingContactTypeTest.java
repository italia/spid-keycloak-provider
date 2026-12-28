package org.keycloak.broker.spid.metadata.extensions;

import org.junit.jupiter.api.Test;
import org.keycloak.broker.spid.SpidIdentityProviderConfig;
import org.keycloak.saml.common.exceptions.ConfigurationException;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class SpidBillingContactTypeTest {

    private SpidIdentityProviderConfig config = mock(SpidIdentityProviderConfig.class);

    @Test
    void build_withoutConfiguration_shouldReturnEmpty() throws ConfigurationException {
        assertEquals(Optional.empty(), SpidBillingContactType.build(config));
    }

    @Test
    void build_withBlanks_shouldReturnEmpty() throws ConfigurationException {
        stubBillingContact("", "", "");
        assertEquals(Optional.empty(), SpidBillingContactType.build(config));
    }

    @Test
    void build_withPublicSP_shouldReturnEmpty() throws ConfigurationException {
        stubFilledBillingContact(false);
        assertEquals(Optional.empty(), SpidBillingContactType.build(config));
    }

    @Test
    void build_withPrivateSP_shouldReturnSpidBillingContactTypePrivateSP() throws ConfigurationException {
        stubFilledBillingContact(true);
        Optional<SpidBillingContactType> optionalBilling = SpidBillingContactType.build(config);
        assertTrue(optionalBilling.isPresent());
        assertTrue(optionalBilling.get() instanceof SpidBillingContactTypePrivateSP);
    }

    @Test
    void build_withPrivateSPAllData_shouldReturnSpidBillingContactTypePrivateSP() throws ConfigurationException {
        stubFilledBillingContact(true);
        when(config.getBillingContactRegistryName()).thenReturn("Registry Name");
        when(config.getBillingContactSiteAddress()).thenReturn("StreetName");
        when(config.getBillingContactSiteNumber()).thenReturn("111");
        when(config.getBillingContactSiteCity()).thenReturn("City");
        when(config.getBillingContactSiteZipCode()).thenReturn("zip");
        when(config.getBillingContactSiteProvince()).thenReturn("Province");
        when(config.getBillingContactSiteCountry()).thenReturn("IT");
        Optional<SpidBillingContactType> optionalBilling = SpidBillingContactType.build(config);
        assertTrue(optionalBilling.isPresent());
        assertTrue(optionalBilling.get() instanceof SpidBillingContactTypePrivateSP);
    }

    @Test
    void createPersonalData_withItalianVatNumber_shouldSplitCountryAndCode() throws ConfigurationException {
        when(config.getVatNumber()).thenReturn("IT01234567890");
        assertEquals(List.of("fpa:IdFiscaleIVA=IT|01234567890", "fpa:Anagrafica=Registry Name"), personalData());
    }

    @Test
    void createPersonalData_withForeignVatNumber_shouldKeepTheWholeCode() throws ConfigurationException {
        when(config.getVatNumber()).thenReturn("DE123456789");
        assertEquals(List.of("fpa:IdFiscaleIVA=DE|123456789", "fpa:Anagrafica=Registry Name"), personalData());
        when(config.getVatNumber()).thenReturn("NL123456789B01");
        assertEquals(List.of("fpa:IdFiscaleIVA=NL|123456789B01", "fpa:Anagrafica=Registry Name"), personalData());
    }

    @Test
    void createPersonalData_withFiscalCodeOnly_shouldUseTheFiscalCode() throws ConfigurationException {
        when(config.getFiscalCode()).thenReturn("01234567890");
        assertEquals(List.of("fpa:CodiceFiscale=01234567890", "fpa:Anagrafica=Registry Name"), personalData());
    }

    @Test
    void createPersonalData_withInvalidVatNumber_shouldUseTheFiscalCode() throws ConfigurationException {
        when(config.getVatNumber()).thenReturn("01234567890");
        when(config.getFiscalCode()).thenReturn("01234567890");
        assertEquals(List.of("fpa:CodiceFiscale=01234567890", "fpa:Anagrafica=Registry Name"), personalData());
    }

    @Test
    void createPersonalData_withoutTaxIdentifiers_shouldNotAddAnEmptyElement() throws ConfigurationException {
        assertEquals(List.of("fpa:Anagrafica=Registry Name"), personalData());
    }

    @Test
    void createHeadQuarters_withoutCountry_shouldDefaultToItaly() throws ConfigurationException {
        assertEquals("IT", headQuartersCountry(null));
        assertEquals("IT", headQuartersCountry(""));
    }

    @Test
    void createHeadQuarters_withLowercaseCountry_shouldWriteItUppercase() throws ConfigurationException {
        assertEquals("IT", headQuartersCountry("it"));
        assertEquals("DE", headQuartersCountry("de"));
    }

    private String headQuartersCountry(String configured) throws ConfigurationException {
        stubFilledBillingContact(true);
        when(config.getBillingContactSiteCountry()).thenReturn(configured);
        Element headQuarters = new SpidBillingContactTypePrivateSP(config).createHeadQuarters(config);
        // The country is the only field set, so the only child
        assertEquals(1, headQuarters.getChildNodes().getLength());
        assertEquals("fpa:Nazione", headQuarters.getFirstChild().getNodeName());
        return headQuarters.getFirstChild().getTextContent();
    }

    /** Children of fpa:DatiAnagrafici as "name=values", with the values of nested elements joined by "|". */
    private List<String> personalData() throws ConfigurationException {
        stubFilledBillingContact(true);
        when(config.getBillingContactRegistryName()).thenReturn("Registry Name");
        Element personalData = new SpidBillingContactTypePrivateSP(config).createPersonalData(config);
        List<String> children = new ArrayList<>();
        for (Node child = personalData.getFirstChild(); child != null; child = child.getNextSibling()) {
            List<String> values = new ArrayList<>();
            for (Node value = child.getFirstChild(); value != null; value = value.getNextSibling()) {
                values.add(value.getTextContent());
            }
            children.add(child.getNodeName() + "=" + String.join("|", values));
        }
        return children;
    }

    private void stubBillingContact(String company, String email, String phone) {
        when(config.getBillingContactCompany()).thenReturn(company);
        when(config.getBillingContactEmail()).thenReturn(email);
        when(config.getBillingContactPhone()).thenReturn(phone);
    }

    private void stubFilledBillingContact(boolean spPrivate) {
        stubBillingContact("Billing contact company", "billing@domain.test", "+39 987 654 321");
        when(config.isSpPrivate()).thenReturn(spPrivate);
    }
}
