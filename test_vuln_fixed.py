import contextlib
import io
import sqlite3
import unittest
from unittest.mock import patch

import vuln_fixed


class SecureLoginTests(unittest.TestCase):
    def setUp(self):
        self.connection = vuln_fixed.create_database()

    def tearDown(self):
        self.connection.close()

    def test_valid_credentials_authenticate(self):
        vuln_fixed.create_user(self.connection, "aluna", "senha-forte")

        self.assertEqual(
            vuln_fixed.login(self.connection, "aluna", "senha-forte"),
            (1, "aluna"),
        )

    def test_invalid_password_is_rejected(self):
        vuln_fixed.create_user(self.connection, "aluna", "senha-forte")

        self.assertIsNone(vuln_fixed.login(self.connection, "aluna", "incorreta"))

    def test_unknown_user_is_rejected(self):
        self.assertIsNone(vuln_fixed.login(self.connection, "desconhecida", "senha"))

    def test_database_has_no_preconfigured_accounts(self):
        count = self.connection.execute("SELECT COUNT(*) FROM users").fetchone()[0]

        self.assertEqual(count, 0)

    def test_sql_injection_input_does_not_bypass_authentication(self):
        vuln_fixed.create_user(self.connection, "aluna", "senha-forte")

        self.assertIsNone(
            vuln_fixed.login(self.connection, "' OR 1=1 -- ", "qualquer")
        )

    def test_quotes_in_legitimate_username_are_treated_as_data(self):
        vuln_fixed.create_user(self.connection, "o'brien", "senha-forte")

        self.assertEqual(
            vuln_fixed.login(self.connection, "o'brien", "senha-forte"),
            (1, "o'brien"),
        )

    def test_database_stores_salted_hash_not_plaintext_password(self):
        password = "senha-nao-armazenada-em-claro"
        vuln_fixed.create_user(self.connection, "aluna", password)
        salt, password_hash = self.connection.execute(
            "SELECT salt, password_hash FROM users WHERE username = ?", ("aluna",)
        ).fetchone()

        self.assertNotEqual(password_hash, password.encode("utf-8"))
        self.assertEqual(len(salt), vuln_fixed._SALT_BYTES)

    def test_empty_credentials_are_rejected(self):
        with self.assertRaises(ValueError):
            vuln_fixed.create_user(self.connection, "", "senha")
        with self.assertRaises(ValueError):
            vuln_fixed.create_user(self.connection, "aluna", "")

    def test_cli_registers_and_logs_in_without_exposing_password(self):
        password = "segredo-de-teste"
        output = io.StringIO()
        with patch("builtins.input", side_effect=["aluna", "aluna"]), patch(
            "getpass.getpass", side_effect=[password, password, password]
        ), contextlib.redirect_stdout(output):
            vuln_fixed.main()

        self.assertIn("[SUCESSO] Login realizado: aluna", output.getvalue())
        self.assertNotIn(password, output.getvalue())
        self.assertNotIn("SELECT", output.getvalue())

    def test_cli_rejects_wrong_password_without_exposing_password(self):
        correct_password = "senha-correta"
        wrong_password = "senha-errada-secreta"
        output = io.StringIO()
        with patch("builtins.input", side_effect=["aluna", "aluna"]), patch(
            "getpass.getpass",
            side_effect=[correct_password, correct_password, wrong_password],
        ), contextlib.redirect_stdout(output):
            vuln_fixed.main()

        self.assertIn("[NEGADO] Usuário ou senha incorretos.", output.getvalue())
        self.assertNotIn(correct_password, output.getvalue())
        self.assertNotIn(wrong_password, output.getvalue())
        self.assertNotIn("SELECT", output.getvalue())

    def test_cli_rejects_mismatched_registration_passwords_without_side_effects(self):
        first_password = "senha-inicial-secreta"
        confirmation = "senha-divergente-secreta"
        connection = vuln_fixed.create_database()
        output = io.StringIO()

        with patch("vuln_fixed.create_database", return_value=connection), patch(
            "builtins.input", return_value="aluna"
        ), patch(
            "getpass.getpass", side_effect=[first_password, confirmation]
        ), patch("vuln_fixed.create_user") as create_user, contextlib.redirect_stdout(
            output
        ):
            vuln_fixed.main()

        self.assertIn("[NEGADO] As senhas não conferem.", output.getvalue())
        self.assertNotIn(first_password, output.getvalue())
        self.assertNotIn(confirmation, output.getvalue())
        create_user.assert_not_called()
        with self.assertRaises(sqlite3.ProgrammingError):
            connection.execute("SELECT 1")

    def test_cli_hides_database_error_details(self):
        output = io.StringIO()
        with patch("builtins.input", side_effect=["aluna", "aluna"]), patch(
            "getpass.getpass", side_effect=["senha", "senha", "senha"]
        ), patch(
            "vuln_fixed.login",
            side_effect=sqlite3.OperationalError("internal SQL detail"),
        ), contextlib.redirect_stdout(output):
            vuln_fixed.main()

        self.assertNotIn("internal SQL detail", output.getvalue())
        self.assertIn("[ERRO]", output.getvalue())


if __name__ == "__main__":
    unittest.main()
