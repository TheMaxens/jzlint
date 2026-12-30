package de.mtg.jzlint.lints.cabf_br;

import java.security.cert.X509Certificate;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

import org.bouncycastle.asn1.ASN1IA5String;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;

import de.mtg.jzlint.EffectiveDate;
import de.mtg.jzlint.JavaLint;
import de.mtg.jzlint.Lint;
import de.mtg.jzlint.LintResult;
import de.mtg.jzlint.Source;
import de.mtg.jzlint.Status;
import de.mtg.jzlint.utils.Utils;

/**************************************************************************************************
 BRs: 7.1.2.7.7 Subscriber Certificate Authority Information Access
 When multiple AccessDescriptions are present with the same accessMethod, each accessLocation MUST
 be unique.
 ***************************************************************************************************/

@Lint(
        name = "e_aia_unique_access_locations",
        description = "When multiple AccessDescriptions are present with the same accessMethod in the AIA extension, then each accessLocation MUST be unique.",
        citation = "BRs: 7.1.2.7.7",
        source = Source.CABF_BASELINE_REQUIREMENTS,
        effectiveDate = EffectiveDate.SC62_EFFECTIVE_DATE)
public class AiaUniqueAccessLocations implements JavaLint {

    @Override
    public LintResult execute(X509Certificate certificate) {

        byte[] rawAia = certificate.getExtensionValue(Extension.authorityInfoAccess.getId());
        AuthorityInformationAccess aia = AuthorityInformationAccess.getInstance(ASN1OctetString.getInstance(rawAia).getOctets());

        Set<String> alreadySeen = new HashSet<>();

        for (AccessDescription accessDescription : aia.getAccessDescriptions()) {

            GeneralName accessLocation = accessDescription.getAccessLocation();

            // other types are not permitted here, but this is not the scope of this lint
            if (accessLocation.getTagNo() != GeneralName.uniformResourceIdentifier) {
                continue;
            }

            String accessMethod = accessDescription.getAccessMethod().getId();
            String url = ASN1IA5String.getInstance(accessLocation.getName()).getString();

            // the same URL is allowed for different access methods, therefore the method is part of the key
            // case-insensitive comparison as in ZLint
            if (!alreadySeen.add(accessMethod + " " + url.toLowerCase(Locale.ROOT))) {
                return LintResult.of(Status.ERROR, String.format("accessLocation %s is found more than once for accessMethod %s", url, accessMethod));
            }
        }

        return LintResult.of(Status.PASS);
    }

    @Override
    public boolean checkApplies(X509Certificate certificate) {
        return Utils.isSubscriberCert(certificate) &&
                Utils.isServerAuthCert(certificate) &&
                Utils.hasAuthorityInformationAccessExtension(certificate);
    }

}
