package de.mtg.jlint.lints.smime;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import de.mtg.jlint.lints.CAExtension;
import de.mtg.jzlint.LintResult;
import de.mtg.jzlint.Status;

class SmimeValidityPeriodTooLongTest {

    @RegisterExtension
    static CAExtension caExtension = new CAExtension();

    @ParameterizedTest
    @CsvSource({
            "smimeStrict825Days.pem, PASS",
            "smimeStrict825DaysPlusOneSecond.pem, ERROR",
            "smimeMultipurpose825Days.pem, PASS",
            "smimeMultipurpose826Days.pem, ERROR",
            "smimeLegacy1185Days.pem, PASS",
            "smimeLegacy1186Days.pem, ERROR",
            "smimeStrict1000DaysBeforeSmimeBr.pem, NE",
            "tls1000Days.pem, NA"
    })
    void lintTest(String filename, Status expectedStatus) throws Exception {
        caExtension.assertLintResult(LintResult.of(expectedStatus), new SmimeValidityPeriodTooLong(), readCertificate(filename));
    }

    @Test
    void caCertificateTest() throws Exception {
        caExtension.assertLintResult(LintResult.of(Status.NA), new SmimeValidityPeriodTooLong(), caExtension.getCaCertificate());
    }

    private static X509Certificate readCertificate(String filename) throws Exception {
        CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509", BouncyCastleProvider.PROVIDER_NAME);
        try (InputStream inputStream = Files.newInputStream(Paths.get("testdata", "smime", filename))) {
            return (X509Certificate) certificateFactory.generateCertificate(inputStream);
        }
    }

}
