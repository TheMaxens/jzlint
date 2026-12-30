package de.mtg.jzlint.lints.cabf_br;

import java.security.cert.X509Certificate;

import de.mtg.jzlint.EffectiveDate;
import de.mtg.jzlint.IneffectiveDate;
import de.mtg.jzlint.JavaLint;
import de.mtg.jzlint.Lint;
import de.mtg.jzlint.LintResult;
import de.mtg.jzlint.Source;
import de.mtg.jzlint.Status;
import de.mtg.jzlint.utils.DateUtils;
import de.mtg.jzlint.utils.Utils;

/**************************************************************************************************
 BRs: 6.3.2 (introduced by ballot SC-081)
 Subscriber Certificates issued on or after 2026-03-15 and before 2027-03-15 SHOULD NOT have a
 Validity Period greater than 199 days and MUST NOT have a Validity Period greater than 200 days.

 For the purpose of calculations, a day is measured as 86,400 seconds. Any amount of time greater
 than this, including fractional seconds and/or leap seconds, shall represent an additional day.
 ***************************************************************************************************/

@Lint(
        name = "e_server_cert_valid_time_longer_than_200_days",
        description = "TLS server certificates issued on or after March 15, 2026 and before March 15, 2027 MUST NOT have a validity period greater than 200 days",
        citation = "BRs: 6.3.2",
        source = Source.CABF_BASELINE_REQUIREMENTS,
        effectiveDate = EffectiveDate.SC081_FIRST_MILESTONE,
        ineffectiveDate = IneffectiveDate.SC081_SECOND_MILESTONE)
public class ServerCertValidTimeLongerThan200Days implements JavaLint {

    private static final int MAX_VALIDITY_IN_DAYS = 200;

    @Override
    public LintResult execute(X509Certificate certificate) {

        int validityInDays = DateUtils.getValidityInDays(certificate);

        if (validityInDays > MAX_VALIDITY_IN_DAYS) {
            return LintResult.of(Status.ERROR, String.format("Certificate has a validity of %d days, allowed are %d days", validityInDays, MAX_VALIDITY_IN_DAYS));
        }
        return LintResult.of(Status.PASS);
    }

    @Override
    public boolean checkApplies(X509Certificate certificate) {
        return Utils.isSubscriberCert(certificate) && Utils.isServerAuthCert(certificate);
    }

}
