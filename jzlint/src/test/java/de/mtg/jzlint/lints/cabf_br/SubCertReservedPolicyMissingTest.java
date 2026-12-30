package de.mtg.jzlint.lints.cabf_br;

import org.junit.jupiter.api.extension.ExtendWith;

import de.mtg.jzlint.LintTest;
import de.mtg.jzlint.LintTestExtension;
import de.mtg.jzlint.Status;

@ExtendWith(LintTestExtension.class)
class SubCertReservedPolicyMissingTest {

    @LintTest(
            name = "e_sub_cert_reserved_policy_missing",
            filename = "tlsPolicyDv.pem",
            expectedResultStatus = Status.PASS)
    void domainValidated() {
    }

    @LintTest(
            name = "e_sub_cert_reserved_policy_missing",
            filename = "tlsPolicyOv.pem",
            expectedResultStatus = Status.PASS)
    void organizationValidated() {
    }

    @LintTest(
            name = "e_sub_cert_reserved_policy_missing",
            filename = "tlsPolicyIv.pem",
            expectedResultStatus = Status.PASS)
    void individualValidated() {
    }

    @LintTest(
            name = "e_sub_cert_reserved_policy_missing",
            filename = "tlsPolicyEv.pem",
            expectedResultStatus = Status.PASS)
    void extendedValidated() {
    }

    @LintTest(
            name = "e_sub_cert_reserved_policy_missing",
            filename = "tlsPolicyPrivateAndDv.pem",
            expectedResultStatus = Status.PASS)
    void privateAndReservedPolicy() {
    }

    @LintTest(
            name = "e_sub_cert_reserved_policy_missing",
            filename = "tlsPolicyOnlyPrivate.pem",
            expectedResultStatus = Status.ERROR)
    void onlyPrivatePolicy() {
    }

    @LintTest(
            name = "e_sub_cert_reserved_policy_missing",
            filename = "tlsPolicyExtensionMissing.pem",
            expectedResultStatus = Status.ERROR)
    void extensionMissing() {
    }

    @LintTest(
            name = "e_sub_cert_reserved_policy_missing",
            filename = "tlsPolicyOnlyPrivateBeforeSC62.pem",
            expectedResultStatus = Status.NE)
    void beforeSC62() {
    }

    @LintTest(
            name = "e_sub_cert_reserved_policy_missing",
            filename = "clientAuthValidity365Days.pem",
            expectedResultStatus = Status.NA)
    void clientAuth() {
    }

    @LintTest(
            name = "e_sub_cert_reserved_policy_missing",
            filename = "subCaValidity3650Days.pem",
            expectedResultStatus = Status.NA)
    void subCa() {
    }

}
