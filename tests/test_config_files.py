from lohkaus.config import load_file_env


def test_file_env_reads_secret(tmp_path):
    secret = tmp_path / "db_url"
    secret.write_text("mssql+pyodbc://u:p@sql01/lohkaus?driver=ODBC+Driver+18+for+SQL+Server\n")
    env = {"LOHKAUS_DATABASE_URL_FILE": str(secret), "OTHER_FILE": "/nope"}
    load_file_env(env)
    assert env["LOHKAUS_DATABASE_URL"].startswith("mssql+pyodbc://u:p@sql01/")
    assert "OTHER" not in env  # only LOHKAUS_/ANTHROPIC_/OPENAI_ prefixes


def test_file_wins_over_plain_value(tmp_path):
    # The image used to bake LOHKAUS_DATABASE_URL=sqlite:////data/lohkaus.db in; a Swarm secret
    # given through LOHKAUS_DATABASE_URL_FILE must still be used.
    secret = tmp_path / "db_url"
    secret.write_text("postgresql+psycopg://u:p@db/lohkaus\n")
    env = {"LOHKAUS_DATABASE_URL": "sqlite:////data/lohkaus.db", "LOHKAUS_DATABASE_URL_FILE": str(secret)}
    load_file_env(env)
    assert env["LOHKAUS_DATABASE_URL"] == "postgresql+psycopg://u:p@db/lohkaus"


def test_empty_file_variable_ignored():
    env = {"LOHKAUS_API_KEY": "explicit", "LOHKAUS_API_KEY_FILE": ""}
    load_file_env(env)
    assert env["LOHKAUS_API_KEY"] == "explicit"


def test_unreadable_file_fails_loudly(tmp_path):
    import pytest

    with pytest.raises(RuntimeError, match="LOHKAUS_DATABASE_URL_FILE"):
        load_file_env({"LOHKAUS_DATABASE_URL_FILE": str(tmp_path / "missing")})
