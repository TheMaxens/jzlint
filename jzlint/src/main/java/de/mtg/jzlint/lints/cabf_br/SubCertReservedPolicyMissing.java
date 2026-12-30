package de.mtg.jzlint.lints.cabf_br;

import java.security.cert.X509Certificate;

import de.mtg.jzlint.EffectiveDate;
import de.mtg.jzlint.JavaLint;
import de.mtg.jzlint.Lint;
import de.mtg.jzlint.LintResult;
import de.mtg.jzlint.Source;
import de.mtg.jzlint.Status;
import de.mtg.jzlint.utils.BRUtils;
import de.mtg.jzlint.utils.Utils;

/**************************************************************************************************
 BRs: 7.1.2.7.2 - 7.1.2.7.5 and 7.1.2.7.9
 certificatePolicies MUST be present and MUST assert the Reserved Certificate Policy Identifier of
 the given Subscriber Certificate type as a policyIdentifier:

 Domain Validated        2.23.140.1.2.1
 Organization Validated  2.23.140.1.2.2
 Individual Validated    2.23.140.1.2.3
 Extended Validation     2.23.140.1.1
 ***************************************************************************************************/

@Lint(
        name = "e_sub_cert_reserved_policy_missing",
        description = "Subscriber (Server) Certificate must contain a reserved certificate policy identifier",
        citation = "BRs: 7.1.2.7.9",
        source = Source.CABF_BASELINE_REQUIREMENTS,
        effectiveDate = EffectiveDate.SC62_EFFECTIVE_DATE)
public class SubCertReservedPolicyMissing implements JavaLint {

    @Override
    public LintResult execute(X509Certificate certificate) {

        // a missing certificatePolicies extension results in false for all types
        boolean hasReservedPolicy = BRUtils.isDomainValidated(certificate) ||
                BRUtils.isOrganizationValidated(certificate) ||
                BRUtils.isIndividualValidated(certificate) ||
                BRUtils.isExtendedValidated(certificate);

        if (hasReservedPolicy) {
            return LintResult.of(Status.PASS);
        }
        return LintResult.of(Status.ERROR, "Missing a CA/B Forum TLS reserved certificate policy identifier");
    }

    @Override
    public boolean checkApplies(X509Certificate certificate) {
        return Utils.isSubscriberCert(certificate) && Utils.isServerAuthCert(certificate);
    }

}
