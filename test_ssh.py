import paramiko
import os
from dotenv import load_dotenv

load_dotenv()

host = os.getenv("FRIEND_IP")
user = os.getenv("FRIEND_EMAIL")
password = os.getenv("FRIEND_SSH_PASS")

print(f"Testing SSH connection to {host} as {user}...")

client = paramiko.SSHClient()
client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

try:
    client.connect(host, username=user, password=password, timeout=10, banner_timeout=20)
    print("✅ SUCCESS: Authentication passed!")
    stdin, stdout, stderr = client.exec_command('whoami')
    print(f"Whoami: {stdout.read().decode().strip()}")
    client.close()
except paramiko.AuthenticationException:
    print("❌ FAILED: Authentication failed. Username or password incorrect.")
except Exception as e:
    print(f"❌ ERROR: {e}")
