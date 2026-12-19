from netflowviz.config import load_file_env


def test_file_env_reads_secret(tmp_path):
    secret = tmp_path / "db_url"
    secret.write_text("mssql+pyodbc://u:p@sql01/netflowviz?driver=ODBC+Driver+18+for+SQL+Server\n")
    env = {"NETFLOWVIZ_DATABASE_URL_FILE": str(secret), "OTHER_FILE": "/nope"}
    load_file_env(env)
    assert env["NETFLOWVIZ_DATABASE_URL"].startswith("mssql+pyodbc://u:p@sql01/")
    assert "OTHER" not in env  # only NETFLOWVIZ_/ANTHROPIC_/OPENAI_ prefixes


def test_explicit_value_wins(tmp_path):
    secret = tmp_path / "k"
    secret.write_text("from-file")
    env = {"NETFLOWVIZ_API_KEY": "explicit", "NETFLOWVIZ_API_KEY_FILE": str(secret)}
    load_file_env(env)
    assert env["NETFLOWVIZ_API_KEY"] == "explicit"
