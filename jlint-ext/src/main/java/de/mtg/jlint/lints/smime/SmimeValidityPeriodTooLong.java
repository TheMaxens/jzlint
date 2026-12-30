package de.mtg.jlint.lints.smime;

import java.security.cert.X509Certificate;

import de.mtg.jzlint.EffectiveDate;
import de.mtg.jzlint.JavaLint;
import de.mtg.jzlint.Lint;
import de.mtg.jzlint.LintResult;
import de.mtg.jzlint.Source;
import de.mtg.jzlint.Status;
import de.mtg.jzlint.utils.DateUtils;
import de.mtg.jzlint.utils.SMIMEUtils;

/**
 * 6.3.2 Certificate operational periods and key pair usage periods
 * <p>
 * Certificate Maximum Validity Period
 * Strict and Multipurpose: 825 days
 * Legacy: 1185 days
 * <p>
 * For the purpose of calculations, a day is measured as 86,400 seconds. Any amount of time greater
 * than this, including fractional seconds and/or leap seconds, SHALL represent an additional day.
 */
@Lint(
        name = "e_smime_validity_period_too_long",
        description = "Check if the validity period of a subscriber certificate exceeds 825 days (Strict and Multipurpose) or 1185 days (Legacy)",
        citation = "SMIME BR 6.3.2",
        source = Source.CABF_SMIME_BASELINE_REQUIREMENTS,
        effectiveDate = EffectiveDate.SMIME_BR_1_0_DATE)
public class SmimeValidityPeriodTooLong implements JavaLint {

    private static final int MAX_DAYS_STRICT_AND_MULTIPURPOSE = 825;
    private static final int MAX_DAYS_LEGACY = 1185;

    @Override
    public LintResult execute(X509Certificate certificate) {

        // if policies of several generations are present the shortest period is relevant
        boolean isStrictOrMultipurpose = SMIMEUtils.isStrictSMIMECertificate(certificate) ||
                SMIMEUtils.isMultipurposeSMIMECertificate(certificate);
        int maxDays = isStrictOrMultipurpose ? MAX_DAYS_STRICT_AND_MULTIPURPOSE : MAX_DAYS_LEGACY;

        int validityInDays = DateUtils.getValidityInDays(certificate);

        if (validityInDays > maxDays) {
            return LintResult.of(Status.ERROR, String.format("Certificate has a validity of %d days, allowed are %d days", validityInDays, maxDays));
        }
        return LintResult.of(Status.PASS);
    }

    @Override
    public boolean checkApplies(X509Certificate certificate) {
        return SMIMEUtils.isSMIMEBRSubscriberCertificate(certificate);
    }

}
