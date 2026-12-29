package org.keycloak.broker.spid.metadata.extensions;

import org.jboss.logging.Logger;
import org.keycloak.broker.spid.SpidIdentityProviderConfig;
import org.keycloak.saml.common.exceptions.ConfigurationException;
import org.keycloak.saml.common.util.StringUtil;
import org.w3c.dom.Element;

import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

public class SpidBillingContactTypePrivateSP extends SpidBillingContactType {
    protected static final Logger logger = Logger.getLogger(SpidBillingContactTypePrivateSP.class);
    public static final String XMLNS_NS = "http://www.w3.org/2000/xmlns/";
    public static final String SPID_METADATA_INVOICING_EXTENSIONS_NS = "https://spid.gov.it/invoicing-extensions";
    /** Country code followed by the national number, up to 28 characters as in the invoicing schema. */
    private static final Pattern VAT_NUMBER = Pattern.compile("[A-Z]{2}[A-Za-z0-9]{1,28}");
    private static final String DEFAULT_COUNTRY = "IT";

    public SpidBillingContactTypePrivateSP(final SpidIdentityProviderConfig config) throws ConfigurationException {
        super(config);

        final Element customerTransferee = createElement("fpa:CessionarioCommittente");
        customerTransferee.appendChild(createPersonalData(config));
        customerTransferee.appendChild(createHeadQuarters(config));
        extensions.addExtension(customerTransferee);
    }

    protected Element createPersonalData(final SpidIdentityProviderConfig config) {
        final Element personalData = createElement("fpa:DatiAnagrafici");

        // The schema needs at least one of the two, and neither can be empty
        final String vatNumber = config.getVatNumber();
        if (vatNumber != null && VAT_NUMBER.matcher(vatNumber).matches()) {
            final Element vatFiscalCode = createElement("fpa:IdFiscaleIVA");
            createElement("fpa:IdPaese", vatNumber.substring(0, 2)).ifPresent(vatFiscalCode::appendChild);
            createElement("fpa:IdCodice", vatNumber.substring(2)).ifPresent(vatFiscalCode::appendChild);
            personalData.appendChild(vatFiscalCode);
        } else {
            if (!StringUtil.isNullOrEmpty(vatNumber)) {
                logger.errorf("Invalid VAT number %s: it must start with the country code, e.g. IT01234567890", vatNumber);
            } else if (StringUtil.isNullOrEmpty(config.getFiscalCode())) {
                logger.error("The billing contact of a private SP needs a VAT number or a fiscal code");
            }
            createElement("fpa:CodiceFiscale", config.getFiscalCode()).ifPresent(personalData::appendChild);
        }

        final Element registry = createElement("fpa:Anagrafica");
        createElement("fpa:Denominazione", config.getBillingContactRegistryName()).ifPresent(registry::appendChild);
        personalData.appendChild(registry);

        return personalData;
    }

    protected Element createHeadQuarters(final SpidIdentityProviderConfig config) {
        Element headQuarters = createElement("fpa:Sede");
        createElement("fpa:Indirizzo", config.getBillingContactSiteAddress()).ifPresent(headQuarters::appendChild);
        createElement("fpa:NumeroCivico", config.getBillingContactSiteNumber()).ifPresent(headQuarters::appendChild);
        createElement("fpa:CAP", config.getBillingContactSiteZipCode()).ifPresent(headQuarters::appendChild);
        createElement("fpa:Comune", config.getBillingContactSiteCity()).ifPresent(headQuarters::appendChild);
        createElement("fpa:Provincia", config.getBillingContactSiteProvince()).ifPresent(headQuarters::appendChild);
        // Mandatory in the schema, which only accepts two uppercase letters
        final String country = config.getBillingContactSiteCountry();
        createElement("fpa:Nazione", StringUtil.isNullOrEmpty(country) ? DEFAULT_COUNTRY : country.toUpperCase(Locale.ROOT))
            .ifPresent(headQuarters::appendChild);
        return headQuarters;
    }

    protected Element createElement(String name) {
        Element element = doc.createElementNS(SPID_METADATA_INVOICING_EXTENSIONS_NS, name);
        element.setAttributeNS(XMLNS_NS, "xmlns:fpa", SPID_METADATA_INVOICING_EXTENSIONS_NS);
        return element;
    }

    protected Optional<Element> createElement(String name, String value) {
        if (StringUtil.isNullOrEmpty(value)) {
            return Optional.empty();
        }
        Element element = doc.createElementNS(SPID_METADATA_INVOICING_EXTENSIONS_NS, name);
        element.setAttributeNS(XMLNS_NS, "xmlns:fpa", SPID_METADATA_INVOICING_EXTENSIONS_NS);
        element.setTextContent(value);
        return Optional.of(element);
    }

}
