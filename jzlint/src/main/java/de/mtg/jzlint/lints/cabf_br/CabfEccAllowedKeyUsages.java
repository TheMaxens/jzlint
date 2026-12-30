package de.mtg.jzlint.lints.cabf_br;

import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;

import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;

import de.mtg.jzlint.EffectiveDate;
import de.mtg.jzlint.JavaLint;
import de.mtg.jzlint.Lint;
import de.mtg.jzlint.LintResult;
import de.mtg.jzlint.Source;
import de.mtg.jzlint.Status;
import de.mtg.jzlint.utils.Utils;

/**************************************************************************************************
 BRs: 7.1.2.7.11 Subscriber Certificate Key Usage, Key Usage for ECC Public Keys

 digitalSignature   permitted      MUST
 keyAgreement       permitted      NOT RECOMMENDED
 all other values   not permitted
 ***************************************************************************************************/

@Lint(
        name = "e_cabf_ecc_allowed_key_usages",
        description = "For certificates with ECC public keys, digitalSignature MUST be present and only digitalSignature and keyAgreement key usages are allowed.",
        citation = "BRs: 7.1.2.7.11",
        source = Source.CABF_BASELINE_REQUIREMENTS,
        effectiveDate = EffectiveDate.SC62_EFFECTIVE_DATE)
public class CabfEccAllowedKeyUsages implements JavaLint {

    private static final int[] PROHIBITED_KEY_USAGES = {
            KeyUsage.nonRepudiation,
            KeyUsage.keyEncipherment,
            KeyUsage.dataEncipherment,
            KeyUsage.keyCertSign,
            KeyUsage.cRLSign,
            KeyUsage.encipherOnly,
            KeyUsage.decipherOnly
    };

    @Override
    public LintResult execute(X509Certificate certificate) {

        byte[] rawKeyUsage = certificate.getExtensionValue(Extension.keyUsage.getId());
        KeyUsage keyUsage = KeyUsage.getInstance(ASN1OctetString.getInstance(rawKeyUsage).getOctets());

        if (!keyUsage.hasUsages(KeyUsage.digitalSignature)) {
            return LintResult.of(Status.ERROR, "digitalSignature is required for certificates with ECC public keys");
        }

        for (int prohibitedKeyUsage : PROHIBITED_KEY_USAGES) {
            if (keyUsage.hasUsages(prohibitedKeyUsage)) {
                return LintResult.of(Status.ERROR, "Only digitalSignature and keyAgreement are allowed for certificates with ECC public keys");
            }
        }

        return LintResult.of(Status.PASS);
    }

    @Override
    public boolean checkApplies(X509Certificate certificate) {
        return Utils.isSubscriberCert(certificate) &&
                Utils.isServerAuthCert(certificate) &&
                hasEccPublicKey(certificate) &&
                Utils.hasKeyUsageExtension(certificate);
    }

    // Reads only the algorithm identifier. Utils.isPublicKeyECC decodes the whole key and throws an
    // exception for certificates with a malformed (e.g. RSA) public key.
    private static boolean hasEccPublicKey(X509Certificate certificate) {
        try {
            return X9ObjectIdentifiers.id_ecPublicKey.equals(
                    Certificate.getInstance(certificate.getEncoded()).getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm());
        } catch (CertificateEncodingException ex) {
            throw new RuntimeException(ex);
        }
    }

}
