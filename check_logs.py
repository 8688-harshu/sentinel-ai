from api.database import SessionLocal
from sqlalchemy import text
from datetime import datetime

def check():
    session = SessionLocal()
    try:
        # Check My_PC
        q_my = text("SELECT count(*), MAX(timestamp) FROM alerts WHERE system_id = 'My_PC'")
        res_my = session.execute(q_my).fetchone()
        
        # Check Friend_PC
        q_fr = text("SELECT count(*), MAX(timestamp) FROM alerts WHERE system_id = 'Friend_PC'")
        res_fr = session.execute(q_fr).fetchone()
        
        print(f"--- GLOBAL LOG STATS ---")
        print(f"My_PC:       Total Alerts: {res_my[0]} | Latest: {res_my[1]}")
        print(f"Friend_PC: Total Alerts: {res_fr[0]} | Latest: {res_fr[1]}")
        
        now = datetime.utcnow()
        print(f"Current UTC: {now}")
        
    except Exception as e:
        print(f"Error: {e}")
    finally:
        session.close()

if __name__ == "__main__":
    check()
