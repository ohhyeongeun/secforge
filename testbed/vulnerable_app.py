# Intentional Python vulnerabilities for SecForge SAST verification (DO NOT DEPLOY)
import os
import pickle
import subprocess
import yaml

DB_PASSWORD = "SuperSecretProdPassword123!"

def dangerous_handlers(user_input, cursor, raw_bytes, raw_yaml):
    # Arbitrary code execution
    eval(user_input)

    # Insecure deserialization
    pickle.loads(raw_bytes)
    yaml.load(raw_yaml)

    # OS command injection
    os.system("ping -c 1 " + user_input)
    subprocess.run("echo " + user_input, shell=True)

    # SQL Injection via f-string
    cursor.execute(f"SELECT * FROM accounts WHERE name = '{user_input}'")
