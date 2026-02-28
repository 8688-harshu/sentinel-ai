import paramiko
import os
from dotenv import load_dotenv

load_dotenv()

host = os.environ.get("FRIEND_IP", "192.168.68.109")
password = os.environ.get("FRIEND_SSH_PASS", "2003")
usernames = [os.environ.get("FRIEND_SSH_USER", "vadupu\\vadup"), "vadup", "vadupu"]

print(f"🚀 STARTING AGENTLESS HANDSHAKE TEST...")
print(f"Target: {host}")
print(f"Password: {password}")

for user in usernames:
    print(f"\n--- Trying Username: {user} ---")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        # Using the stabilized settings we patched earlier
        client.connect(host, username=user, password=password, timeout=10, banner_timeout=30)
        print(f"✅ CONNECTION SUCCESSFUL!")
        print(f"Authenticated as: {user}")
        
        stdin, stdout, stderr = client.exec_command('whoami')
        print(f"Remote Identity: {stdout.read().decode().strip()}")
        
        client.close()
        print("\n🎉 MISSION COMPLETE: Update your .env with this username!")
        break
    except paramiko.AuthenticationException:
        print(f"❌ AUTH_FAILED: Username or Password rejected.")
    except Exception as e:
        print(f"❌ NETWORK_ERROR: {e}")

print("\n--- Diagnostic Finished ---")
