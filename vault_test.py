import requests
import os

def upload_sensitive_file():
    # 1. Create a dummy sensitive file
    file_path = "sensitive_intel_report.txt"
    with open(file_path, "w") as f:
        f.write("CONFIDENTIAL: List of compromised C2 servers and internal security keys.")
        f.write("\nKey_01: s3cr3t_p4ss_99")
        f.write("\nTarget: ep-silent-credit-aiuki0k8.aws.neon.tech")

    print(f"📄 Created sensitive file: {file_path}")

    # 2. Upload to the Secure Vault API
    url = "http://127.0.0.1:8000/api/vault/upload"
    files = {'file': open(file_path, 'rb')}
    
    try:
        print("🔒 Encrypting and uploading to Neon Cloud Vault...")
        response = requests.post(url, files=files)
        if response.status_code == 200:
            result = response.json()
            print(f"✅ SUCCESS: {result['message']}")
            print(f"🏷️ Vault ID: {result['vault_id']}")
        else:
            print(f"❌ FAILED: {response.status_code} - {response.text}")
    except Exception as e:
        print(f"⚠️ Error during upload: {e}")
    finally:
        # Cleanup
        if os.path.exists(file_path):
            os.remove(file_path)
            print("🧹 Local sensitive file purged.")

if __name__ == "__main__":
    upload_sensitive_file()
