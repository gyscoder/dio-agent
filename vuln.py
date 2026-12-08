
import sqlite3


def create_database():
    """Cria um banco SQLite temporário para o laboratório."""
    connection = sqlite3.connect(":memory:")

    connection.execute("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            password TEXT NOT NULL
        )
    """)

    connection.execute(
        "INSERT INTO users (username, password) VALUES (?, ?)",
        ("admin", "admin123")
    )

    return connection


def login(connection, username, password):
    # VULNERÁVEL: entrada do usuário concatenada diretamente na SQL.
    query = (
        f"SELECT id, username FROM users "
        f"WHERE username = '{username}' AND password = '{password}'"
    )

    print("\n[DEBUG] Consulta executada:")
    print(query)

    cursor = connection.execute(query)
    return cursor.fetchone()


def main():
    connection = create_database()

    print("=== Laboratório educacional de SQL Injection ===")
    print("Banco SQLite em memória. Nenhum serviço de rede é iniciado.")

    username = input("\nUsuário: ")
    password = input("Senha: ")

    try:
        result = login(connection, username, password)

        if result:
            print(f"\n[SUCESSO] Login realizado: {result[1]}")
        else:
            print("\n[NEGADO] Usuário ou senha incorretos.")

    except sqlite3.Error as error:
        print(f"\n[ERRO SQL] {error}")

    finally:
        connection.close()


if __name__ == "__main__":
    main()
