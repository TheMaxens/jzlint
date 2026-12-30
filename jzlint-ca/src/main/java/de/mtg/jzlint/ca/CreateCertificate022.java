package de.mtg.jzlint.ca;

import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.Date;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.PolicyInformation;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/**
 * Certificates for lints:
 * e_server_cert_valid_time_longer_than_200_days,
 * e_sub_cert_reserved_policy_missing,
 * e_aia_unique_access_locations,
 * e_cabf_ecc_allowed_key_usages,
 * e_smime_validity_period_too_long
 * <p>
 * Every certificate starts from a complete TLS or S/MIME profile and changes only the property that
 * is relevant for the test case. The PEM files are written to the directory given as the first
 * argument (TLS) and the second argument (S/MIME).
 */
public class CreateCertificate022 {

    private static final X500Name CA_DN = new X500Name("CN=Lint CA, O=Lint, C=DE");
    private static final String DV = "2.23.140.1.2.1";
    private static final String OV = "2.23.140.1.2.2";
    private static final String IV = "2.23.140.1.2.3";
    private static final String EV = "2.23.140.1.1";
    private static final String PRIVATE_POLICY = "1.3.6.1.4.1.99999.1.1";
    private static final String SMIME_LEGACY = "2.23.140.1.5.1.1";
    private static final String SMIME_MULTIPURPOSE = "2.23.140.1.5.1.2";
    private static final String SMIME_STRICT = "2.23.140.1.5.1.3";
    private static final String OCSP_URL = "http://ocsp.example.com";
    private static final String CA_ISSUERS_URL = "http://certs.example.com/ca.cer";

    private static KeyPair caKeyPair;
    private static KeyPair ecKeyPair;
    private static KeyPair rsaKeyPair;

    public static void main(String[] args) throws Exception {

        if (args.length != 2) {
            throw new IllegalArgumentException("Usage: CreateCertificate022 <TLS output directory> <S/MIME output directory>");
        }

        Security.addProvider(new BouncyCastleProvider());

        var ecGenerator = KeyPairGenerator.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME);
        ecGenerator.initialize(new ECGenParameterSpec("P-256"));
        caKeyPair = ecGenerator.generateKeyPair();
        ecKeyPair = ecGenerator.generateKeyPair();
        var rsaGenerator = KeyPairGenerator.getInstance("RSA", BouncyCastleProvider.PROVIDER_NAME);
        rsaGenerator.initialize(2048);
        rsaKeyPair = rsaGenerator.generateKeyPair();

        var tlsDirectory = Files.createDirectories(Paths.get(args[0]));
        var smimeDirectory = Files.createDirectories(Paths.get(args[1]));

        createValidityCertificates(tlsDirectory);
        createPolicyCertificates(tlsDirectory);
        createAiaCertificates(tlsDirectory);
        createKeyUsageCertificates(tlsDirectory);
        createSmimeCertificates(smimeDirectory);
    }

    private static void createValidityCertificates(Path dir) throws Exception {

        var firstMilestone = utc(2026, 3, 15);
        var secondMilestone = utc(2027, 3, 15);

        tls().validity(utc(2026, 6, 1), 200).write(dir, "tlsValidity200Days");
        // notAfter is inclusive, therefore a single additional second counts as day 201
        tls().validity(utc(2026, 6, 1), 200).extendBySeconds(1).write(dir, "tlsValidity200DaysPlusOneSecond");
        tls().validity(firstMilestone, 201).write(dir, "tlsValidity201DaysOnFirstMilestone");
        tls().validity(firstMilestone.minusSeconds(1), 398).write(dir, "tlsValidity398DaysBeforeFirstMilestone");
        tls().validity(secondMilestone.minusSeconds(1), 201).write(dir, "tlsValidity201DaysBeforeSecondMilestone");
        tls().validity(secondMilestone, 201).write(dir, "tlsValidity201DaysOnSecondMilestone");
        tls().validity(utc(2026, 6, 1), 365).eku(KeyPurposeId.id_kp_clientAuth).policies(PRIVATE_POLICY)
                .write(dir, "clientAuthValidity365Days");
        tls().validity(utc(2026, 6, 1), 3650).ca().write(dir, "subCaValidity3650Days");
    }

    private static void createPolicyCertificates(Path dir) throws Exception {
        tls().policies(DV).write(dir, "tlsPolicyDv");
        tls().policies(OV).subject("CN=www.example.com, O=Lint, L=Darmstadt, C=DE").write(dir, "tlsPolicyOv");
        tls().policies(IV).subject("CN=www.example.com, GIVENNAME=Max, SURNAME=Mustermann, L=Darmstadt, C=DE").write(dir, "tlsPolicyIv");
        tls().policies(EV).subject("CN=www.example.com, O=Lint, L=Darmstadt, C=DE").write(dir, "tlsPolicyEv");
        tls().policies(PRIVATE_POLICY, DV).write(dir, "tlsPolicyPrivateAndDv");
        tls().policies(PRIVATE_POLICY).write(dir, "tlsPolicyOnlyPrivate");
        tls().policies().write(dir, "tlsPolicyExtensionMissing");
        tls().policies(PRIVATE_POLICY).validity(utc(2023, 9, 14), 200).write(dir, "tlsPolicyOnlyPrivateBeforeSC62");
    }

    private static void createAiaCertificates(Path dir) throws Exception {
        tls().aia(ocsp(OCSP_URL), ocsp("http://ocsp2.example.com"), caIssuers(CA_ISSUERS_URL)).write(dir, "aiaUniqueLocations");
        tls().aia(ocsp(OCSP_URL), caIssuers(OCSP_URL)).write(dir, "aiaSameLocationDifferentMethods");
        tls().aia(ocsp(OCSP_URL), ocsp(OCSP_URL), caIssuers(CA_ISSUERS_URL)).write(dir, "aiaDuplicateOcsp");
        tls().aia(ocsp(OCSP_URL), caIssuers(CA_ISSUERS_URL), caIssuers(CA_ISSUERS_URL)).write(dir, "aiaDuplicateCaIssuers");
        tls().aia(ocsp(OCSP_URL), ocsp("http://OCSP.example.com")).write(dir, "aiaDuplicateOcspDifferentCase");
        tls().aia().write(dir, "aiaMissingInTlsCert");
        tls().aia(ocsp(OCSP_URL), ocsp(OCSP_URL)).validity(utc(2023, 9, 14), 200).write(dir, "aiaDuplicateOcspBeforeSC62");
    }

    private static void createKeyUsageCertificates(Path dir) throws Exception {
        tls().keyUsage(KeyUsage.digitalSignature).write(dir, "eccKuDigitalSignature");
        tls().keyUsage(KeyUsage.digitalSignature | KeyUsage.keyAgreement).write(dir, "eccKuDigitalSignatureKeyAgreement");
        tls().keyUsage(KeyUsage.keyAgreement).write(dir, "eccKuOnlyKeyAgreement");
        tls().keyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment).write(dir, "eccKuDigitalSignatureKeyEncipherment");
        tls().keyUsage(KeyUsage.digitalSignature | KeyUsage.keyAgreement | KeyUsage.decipherOnly).write(dir, "eccKuDecipherOnly");
        tls().keyUsage(0).write(dir, "eccKuMissing");
        tls().rsa().keyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment).write(dir, "rsaKuDigitalSignatureKeyEncipherment");
        tls().keyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment).validity(utc(2023, 9, 14), 200)
                .write(dir, "eccKuKeyEnciphermentBeforeSC62");
    }

    private static void createSmimeCertificates(Path dir) throws Exception {
        var notBefore = utc(2024, 6, 1);
        smime(SMIME_STRICT).validity(notBefore, 825).write(dir, "smimeStrict825Days");
        smime(SMIME_STRICT).validity(notBefore, 825).extendBySeconds(1).write(dir, "smimeStrict825DaysPlusOneSecond");
        smime(SMIME_MULTIPURPOSE).validity(notBefore, 825).write(dir, "smimeMultipurpose825Days");
        smime(SMIME_MULTIPURPOSE).validity(notBefore, 826).write(dir, "smimeMultipurpose826Days");
        smime(SMIME_LEGACY).validity(notBefore, 1185).write(dir, "smimeLegacy1185Days");
        smime(SMIME_LEGACY).validity(notBefore, 1186).write(dir, "smimeLegacy1186Days");
        smime(SMIME_STRICT).validity(utc(2023, 8, 31), 1000).write(dir, "smimeStrict1000DaysBeforeSmimeBr");
        tls().validity(notBefore, 1000).write(dir, "tls1000Days");
    }

    private static ZonedDateTime utc(int year, int month, int day) {
        return ZonedDateTime.of(year, month, day, 0, 0, 0, 0, ZoneOffset.UTC);
    }

    private static AccessDescription ocsp(String url) {
        return new AccessDescription(AccessDescription.id_ad_ocsp, new GeneralName(GeneralName.uniformResourceIdentifier, url));
    }

    private static AccessDescription caIssuers(String url) {
        return new AccessDescription(AccessDescription.id_ad_caIssuers, new GeneralName(GeneralName.uniformResourceIdentifier, url));
    }

    private static Profile tls() {
        return new Profile();
    }

    private static Profile smime(String policy) {
        var profile = new Profile();
        profile.subject = "CN=max@example.com";
        profile.subjectAltName = new GeneralName(GeneralName.rfc822Name, "max@example.com");
        return profile.policies(policy).eku(KeyPurposeId.id_kp_emailProtection);
    }

    /**
     * Default values describe a correct Domain Validated TLS certificate with an ECC key.
     */
    private static class Profile {

        private String subject = "CN=www.example.com";
        private GeneralName subjectAltName = new GeneralName(GeneralName.dNSName, "www.example.com");
        private ZonedDateTime notBefore = utc(2026, 6, 1);
        private ZonedDateTime notAfter = notBefore.plusDays(90).minusSeconds(1);
        private KeyPair keyPair = ecKeyPair;
        private String[] policies = {DV};
        private AccessDescription[] aia = {ocsp(OCSP_URL), caIssuers(CA_ISSUERS_URL)};
        private int keyUsage = KeyUsage.digitalSignature;
        private KeyPurposeId eku = KeyPurposeId.id_kp_serverAuth;
        private boolean isCa = false;

        Profile subject(String value) {
            this.subject = value;
            return this;
        }

        /**
         * Validity period of exactly the given number of days. Both notBefore and notAfter belong to the
         * validity period (RFC 5280, 4.1.2.5), therefore one second is subtracted.
         */
        Profile validity(ZonedDateTime start, int days) {
            this.notBefore = start;
            this.notAfter = start.plusDays(days).minusSeconds(1);
            return this;
        }

        Profile extendBySeconds(int seconds) {
            this.notAfter = notAfter.plusSeconds(seconds);
            return this;
        }

        Profile rsa() {
            this.keyPair = rsaKeyPair;
            return this;
        }

        Profile policies(String... oids) {
            this.policies = oids;
            return this;
        }

        Profile aia(AccessDescription... accessDescriptions) {
            this.aia = accessDescriptions;
            return this;
        }

        Profile keyUsage(int usage) {
            this.keyUsage = usage;
            return this;
        }

        Profile eku(KeyPurposeId keyPurposeId) {
            this.eku = keyPurposeId;
            return this;
        }

        Profile ca() {
            this.isCa = true;
            this.subject = "CN=Lint Sub CA, O=Lint, C=DE";
            this.keyUsage = KeyUsage.keyCertSign | KeyUsage.cRLSign;
            return this;
        }

        void write(Path directory, String name) throws Exception {

            var extensionUtils = new JcaX509ExtensionUtils();
            var builder = new X509v3CertificateBuilder(CA_DN, new BigInteger(96, new SecureRandom()).setBit(95),
                    Date.from(notBefore.toInstant()), Date.from(notAfter.toInstant()), new X500Name(subject),
                    SubjectPublicKeyInfo.getInstance(keyPair.getPublic().getEncoded()));

            builder.addExtension(Extension.authorityKeyIdentifier, false, extensionUtils.createAuthorityKeyIdentifier(caKeyPair.getPublic()));
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(isCa));
            builder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(eku));

            if (isCa) {
                builder.addExtension(Extension.subjectKeyIdentifier, false, extensionUtils.createSubjectKeyIdentifier(keyPair.getPublic()));
            } else {
                builder.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(subjectAltName));
            }
            if (keyUsage != 0) {
                builder.addExtension(Extension.keyUsage, true, new KeyUsage(keyUsage));
            }
            if (aia.length > 0) {
                builder.addExtension(Extension.authorityInfoAccess, false, new AuthorityInformationAccess(aia));
            }
            if (policies.length > 0) {
                var policyInformation = new PolicyInformation[policies.length];
                for (int i = 0; i < policies.length; i++) {
                    policyInformation[i] = new PolicyInformation(new ASN1ObjectIdentifier(policies[i]));
                }
                builder.addExtension(Extension.certificatePolicies, false, new CertificatePolicies(policyInformation));
            }
            var crlUrl = new GeneralName(GeneralName.uniformResourceIdentifier, "http://crl.example.com/ca.crl");
            var distributionPoint = new DistributionPoint(new DistributionPointName(new GeneralNames(crlUrl)), null, null);
            builder.addExtension(Extension.cRLDistributionPoints, false, new CRLDistPoint(new DistributionPoint[] {distributionPoint}));

            var contentSigner = new JcaContentSignerBuilder("SHA256WithECDSA")
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME).build(caKeyPair.getPrivate());
            X509CertificateHolder certificate = builder.build(contentSigner);

            var pem = new StringWriter();
            try (var pemWriter = new JcaPEMWriter(pem)) {
                pemWriter.writeObject(certificate);
            }
            var file = directory.resolve(name + ".pem");
            Files.write(file, pem.toString().getBytes(StandardCharsets.US_ASCII));
            System.out.println(file);
        }
    }

}
