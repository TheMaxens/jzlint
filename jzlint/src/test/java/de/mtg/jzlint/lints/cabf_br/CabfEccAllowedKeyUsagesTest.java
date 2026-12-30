package de.mtg.jzlint.lints.cabf_br;

import org.junit.jupiter.api.extension.ExtendWith;

import de.mtg.jzlint.LintTest;
import de.mtg.jzlint.LintTestExtension;
import de.mtg.jzlint.Status;

@ExtendWith(LintTestExtension.class)
class CabfEccAllowedKeyUsagesTest {

    @LintTest(
            name = "e_cabf_ecc_allowed_key_usages",
            filename = "eccKuDigitalSignature.pem",
            expectedResultStatus = Status.PASS)
    void digitalSignature() {
    }

    @LintTest(
            name = "e_cabf_ecc_allowed_key_usages",
            filename = "eccKuDigitalSignatureKeyAgreement.pem",
            expectedResultStatus = Status.PASS)
    void digitalSignatureAndKeyAgreement() {
    }

    @LintTest(
            name = "e_cabf_ecc_allowed_key_usages",
            filename = "eccKuOnlyKeyAgreement.pem",
            expectedResultStatus = Status.ERROR)
    void digitalSignatureMissing() {
    }

    @LintTest(
            name = "e_cabf_ecc_allowed_key_usages",
            filename = "eccKuDigitalSignatureKeyEncipherment.pem",
            expectedResultStatus = Status.ERROR)
    void keyEncipherment() {
    }

    @LintTest(
            name = "e_cabf_ecc_allowed_key_usages",
            filename = "eccKuDecipherOnly.pem",
            expectedResultStatus = Status.ERROR)
    void decipherOnly() {
    }

    @LintTest(
            name = "e_cabf_ecc_allowed_key_usages",
            filename = "eccKuMissing.pem",
            expectedResultStatus = Status.NA)
    void keyUsageMissing() {
    }

    @LintTest(
            name = "e_cabf_ecc_allowed_key_usages",
            filename = "rsaKuDigitalSignatureKeyEncipherment.pem",
            expectedResultStatus = Status.NA)
    void rsaKey() {
    }

    @LintTest(
            name = "e_cabf_ecc_allowed_key_usages",
            filename = "eccKuKeyEnciphermentBeforeSC62.pem",
            expectedResultStatus = Status.NE)
    void beforeSC62() {
    }

    @LintTest(
            name = "e_cabf_ecc_allowed_key_usages",
            filename = "subCaValidity3650Days.pem",
            expectedResultStatus = Status.NA)
    void subCa() {
    }

    @LintTest(
            name = "e_cabf_ecc_allowed_key_usages",
            filename = "badRsaExp.pem",
            expectedResultStatus = Status.NA)
    void malformedRsaKey() {
    }

}
