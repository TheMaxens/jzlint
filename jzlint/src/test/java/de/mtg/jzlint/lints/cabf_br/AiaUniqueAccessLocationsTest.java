package de.mtg.jzlint.lints.cabf_br;

import org.junit.jupiter.api.extension.ExtendWith;

import de.mtg.jzlint.LintTest;
import de.mtg.jzlint.LintTestExtension;
import de.mtg.jzlint.Status;

@ExtendWith(LintTestExtension.class)
class AiaUniqueAccessLocationsTest {

    @LintTest(
            name = "e_aia_unique_access_locations",
            filename = "aiaUniqueLocations.pem",
            expectedResultStatus = Status.PASS)
    void uniqueLocations() {
    }

    @LintTest(
            name = "e_aia_unique_access_locations",
            filename = "aiaSameLocationDifferentMethods.pem",
            expectedResultStatus = Status.PASS)
    void sameLocationDifferentMethods() {
    }

    @LintTest(
            name = "e_aia_unique_access_locations",
            filename = "aiaDuplicateOcsp.pem",
            expectedResultStatus = Status.ERROR)
    void duplicateOcsp() {
    }

    @LintTest(
            name = "e_aia_unique_access_locations",
            filename = "aiaDuplicateCaIssuers.pem",
            expectedResultStatus = Status.ERROR)
    void duplicateCaIssuers() {
    }

    @LintTest(
            name = "e_aia_unique_access_locations",
            filename = "aiaDuplicateOcspDifferentCase.pem",
            expectedResultStatus = Status.ERROR)
    void duplicateOcspDifferentCase() {
    }

    @LintTest(
            name = "e_aia_unique_access_locations",
            filename = "aiaMissingInTlsCert.pem",
            expectedResultStatus = Status.NA)
    void aiaMissing() {
    }

    @LintTest(
            name = "e_aia_unique_access_locations",
            filename = "aiaDuplicateOcspBeforeSC62.pem",
            expectedResultStatus = Status.NE)
    void beforeSC62() {
    }

    @LintTest(
            name = "e_aia_unique_access_locations",
            filename = "subCaValidity3650Days.pem",
            expectedResultStatus = Status.NA)
    void subCa() {
    }

}
