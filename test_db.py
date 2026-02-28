import os
import sys
from sqlalchemy import create_engine
from dotenv import load_dotenv

load_dotenv()

def test_connection():
    neon_url = os.getenv("NEON_DATABASE_URL")
    if not neon_url:
        print("❌ Error: NEON_DATABASE_URL not found in .env")
        return

    print(f"Testing connection to: {neon_url.split('@')[-1] if '@' in neon_url else neon_url}")
    
    try:
        engine = create_engine(neon_url)
        with engine.connect() as conn:
            print("✅ Success: Connected to Neon Database!")
    except Exception as e:
        print(f"❌ Connection Failed: {e}")

if __name__ == "__main__":
    test_connection()
