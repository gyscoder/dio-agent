"""Exemplo de autenticação SQLite corrigido para o laboratório.

Este módulo mantém o banco em memória e não cria contas ou senhas padrão.
Em uma aplicação real, a criação e persistência de usuários precisam seguir
um processo de provisionamento seguro.
"""

import getpass
import hashlib
import hmac
import secrets
import sqlite3


_PBKDF2_ITERATIONS = 310_000
_SALT_BYTES = 16


def _derive_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        _PBKDF2_ITERATIONS,
    )


def create_database() -> sqlite3.Connection:
    """Cria um banco SQLite temporário sem usuário ou senha embutidos."""
    connection = sqlite3.connect(":memory:")
    connection.execute(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            salt BLOB NOT NULL,
            password_hash BLOB NOT NULL
        )
        """
    )
    return connection


def create_user(connection: sqlite3.Connection, username: str, password: str) -> None:
    """Armazena uma credencial com salt aleatório e hash lento."""
    if not username or not password:
        raise ValueError("Usuário e senha não podem estar vazios.")

    salt = secrets.token_bytes(_SALT_BYTES)
    password_hash = _derive_password(password, salt)
    connection.execute(
        "INSERT INTO users (username, salt, password_hash) VALUES (?, ?, ?)",
        (username, salt, password_hash),
    )


def login(connection: sqlite3.Connection, username: str, password: str):
    """Autentica usando consulta parametrizada e comparação constante."""
    row = connection.execute(
        "SELECT id, username, salt, password_hash FROM users WHERE username = ?",
        (username,),
    ).fetchone()

    if row is None:
        # Mantém o custo do hash para reduzir enumeração por diferença de tempo.
        _derive_password(password, bytes(_SALT_BYTES))
        return None

    user_id, stored_username, salt, expected_hash = row
    supplied_hash = _derive_password(password, salt)
    if not hmac.compare_digest(supplied_hash, expected_hash):
        return None

    return user_id, stored_username


def main() -> None:
    connection = create_database()
    print("=== Demonstração segura de autenticação SQLite ===")
    print("Banco temporário em memória; nenhuma conta padrão existe.")
    print("Crie uma conta temporária para esta demonstração.")

    try:
        username = input("\nNovo usuário: ")
        password = getpass.getpass("Crie uma senha: ")
        confirmation = getpass.getpass("Confirme a senha: ")

        if password != confirmation:
            print("\n[NEGADO] As senhas não conferem.")
            return

        create_user(connection, username, password)
        print("\nConta temporária criada. Faça login para continuar.")

        login_username = input("Usuário: ")
        login_password = getpass.getpass("Senha: ")
        result = login(connection, login_username, login_password)
        if result:
            print(f"\n[SUCESSO] Login realizado: {result[1]}")
        else:
            print("\n[NEGADO] Usuário ou senha incorretos.")
    except ValueError:
        print("\n[ERRO] Usuário ou senha inválidos.")
    except sqlite3.Error:
        # Não exponha SQL, dados de entrada nem detalhes internos ao usuário.
        print("\n[ERRO] Não foi possível processar a autenticação.")
    finally:
        connection.close()


if __name__ == "__main__":
    main()
