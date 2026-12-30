package de.mtg.jzlint.lints.cabf_br;

import org.junit.jupiter.api.extension.ExtendWith;

import de.mtg.jzlint.LintTest;
import de.mtg.jzlint.LintTestExtension;
import de.mtg.jzlint.Status;

@ExtendWith(LintTestExtension.class)
class ServerCertValidTimeLongerThan200DaysTest {

    @LintTest(
            name = "e_server_cert_valid_time_longer_than_200_days",
            filename = "tlsValidity200Days.pem",
            expectedResultStatus = Status.PASS)
    void exactly200Days() {
    }

    @LintTest(
            name = "e_server_cert_valid_time_longer_than_200_days",
            filename = "tlsValidity200DaysPlusOneSecond.pem",
            expectedResultStatus = Status.ERROR)
    void oneSecondTooLong() {
    }

    @LintTest(
            name = "e_server_cert_valid_time_longer_than_200_days",
            filename = "tlsValidity201DaysOnFirstMilestone.pem",
            expectedResultStatus = Status.ERROR)
    void onFirstMilestone() {
    }

    @LintTest(
            name = "e_server_cert_valid_time_longer_than_200_days",
            filename = "tlsValidity398DaysBeforeFirstMilestone.pem",
            expectedResultStatus = Status.NE)
    void beforeFirstMilestone() {
    }

    @LintTest(
            name = "e_server_cert_valid_time_longer_than_200_days",
            filename = "tlsValidity201DaysBeforeSecondMilestone.pem",
            expectedResultStatus = Status.ERROR)
    void beforeSecondMilestone() {
    }

    @LintTest(
            name = "e_server_cert_valid_time_longer_than_200_days",
            filename = "tlsValidity201DaysOnSecondMilestone.pem",
            expectedResultStatus = Status.NE)
    void onSecondMilestone() {
    }

    @LintTest(
            name = "e_server_cert_valid_time_longer_than_200_days",
            filename = "clientAuthValidity365Days.pem",
            expectedResultStatus = Status.NA)
    void clientAuth() {
    }

    @LintTest(
            name = "e_server_cert_valid_time_longer_than_200_days",
            filename = "subCaValidity3650Days.pem",
            expectedResultStatus = Status.NA)
    void subCa() {
    }

}
