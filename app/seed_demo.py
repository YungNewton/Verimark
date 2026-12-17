"""Creates deterministic, clearly labelled academic demo data. NOT for production use."""
import argparse
import os
from datetime import date,datetime,timedelta,timezone
from pathlib import Path
from .db import database, init_db, now_iso
from .main import ph

NAMES = [
 ('Amina','Yusuf','Computer Science'),('Daniel','Okafor','Computer Science'),
 ('Zara','Ibrahim','Computer Science'),('Tobi','Adeyemi','Computer Science'),
 ('Chidera','Nwosu','Computer Science'),('Maryam','Bello','Computer Science'),
 ('Emeka','Obi','Computer Science'),('Fatima','Abdullahi','Computer Science'),
 ('David','Eze','Computer Science'),('Praise','Johnson','Computer Science'),
 ('Hauwa','Musa','Computer Science'),('Samuel','Ojo','Computer Science'),
 ('Adaora','Chukwu','Engineering'),('Ibrahim','Sani','Engineering'),
 ('Esther','Adebayo','Engineering'),('Khalid','Usman','Engineering'),
 ('Ngozi','Nnamdi','Engineering'),('Favour','Okon','Engineering'),
 ('Gabriel','Adekunle','Engineering'),('Blessing','Umeh','Engineering'),
 ('Yewande','Lawal','Economics'),('Chisom','Onyeka','Economics'),
 ('Yusuf','Mohammed','Economics'),('Grace','Ekanem','Economics'),
 ('Michael','Oladele','Economics'),('Ruth','Nwankwo','Economics'),
 ('Sophia','James','Biological Sciences'),('Victor','Etim','Biological Sciences'),
 ('Halima','Aliyu','Biological Sciences'),('Olivia','Udo','Biological Sciences'),
 ('Kelechi','Ezeani','Biological Sciences'),('Sarah','Danjuma','Biological Sciences'),
]


def seed(path):
    init_db(path)
    with database(path) as con:
        if con.execute('SELECT COUNT(*) FROM users').fetchone()[0]:
            return False
        con.execute('''INSERT INTO users(full_name,email,password_hash,role,active,created_at)
            VALUES(?,?,?,?,?,?)''',('Dr. Ada Williams','admin@verimark.edu',ph.hash('DemoPass!2026'),'admin',1,now_iso()))
        con.execute('''INSERT INTO users(full_name,email,password_hash,role,active,created_at)
            VALUES(?,?,?,?,?,?)''',('Michael Thomas','staff@verimark.edu',ph.hash('StaffPass!2026'),'invigilator',1,now_iso()))
        con.execute('''INSERT INTO users(full_name,email,password_hash,role,active,created_at)
            VALUES(?,?,?,?,?,?)''',('Uche Martins','officer@verimark.edu',ph.hash('StaffPass!2026'),'invigilator',1,now_iso()))
        for i,(first,last,dept) in enumerate(NAMES):
            level='300' if i<20 else '200'
            code={'Computer Science':'CSC','Engineering':'ENG','Economics':'ECO','Biological Sciences':'BIO'}[dept]
            con.execute('''INSERT INTO students(matric,first_name,last_name,email,department,level,status,demo_enrolled,created_at)
                VALUES(?,?,?,?,?,?,?,?,?)''',
                (f'UNI/{code}/24/{i+1:03d}',first,last,f'{first.lower()}.{last.lower()}{i}@student.uni.edu',dept,level,'active',1 if i<27 else 0,now_iso()))
        today=date.today()
        exams=[
          ('GST 301','Research Methods & Ethics','All Departments','All',today.isoformat(),'09:00',120,'CBT Hall A','active'),
          ('CSC 305','Database Management Systems','Computer Science','300',today.isoformat(),'13:00',120,'ICT Complex 02','active'),
          ('ENG 302','Digital Systems Design','Engineering','300',(today+timedelta(days=1)).isoformat(),'10:00',180,'Engineering Hall B','scheduled'),
          ('ECO 204','Principles of Macroeconomics','Economics','200',(today+timedelta(days=2)).isoformat(),'11:00',120,'Auditorium C','scheduled'),
          ('GST 201','Communication in English','All Departments','All',(today-timedelta(days=3)).isoformat(),'08:00',90,'CBT Hall A','completed')]
        for code,title,dept,level,day,start,duration,venue,status in exams:
            con.execute('''INSERT INTO exams(code,title,department,level,exam_date,start_time,duration,venue,status,created_at)
                VALUES(?,?,?,?,?,?,?,?,?,?)''',(code,title,dept,level,day,start,duration,venue,status,now_iso()))
        utc_now=datetime.now(timezone.utc)
        for j in range(17):
            con.execute('''INSERT INTO attendance(student_id,exam_id,recorded_by,verified_at,verification_mode)
                VALUES(?,?,?,?,?)''',(j+1,1,2,(utc_now-timedelta(minutes=10+j*4)).isoformat(timespec='seconds'),'simulation'))
        for j in range(7):
            con.execute('''INSERT INTO attendance(student_id,exam_id,recorded_by,verified_at,verification_mode)
                VALUES(?,?,?,?,?)''',(j+1,2,3,(utc_now-timedelta(minutes=8+j*7)).isoformat(timespec='seconds'),'simulation'))
        for j in range(20):
            con.execute('''INSERT INTO attendance(student_id,exam_id,recorded_by,verified_at,verification_mode)
                VALUES(?,?,?,?,?)''',(j+1,5,2,(utc_now-timedelta(days=3,minutes=j*6)).isoformat(timespec='seconds'),'simulation'))
    return True


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--allow-demo',action='store_true',help='Explicitly acknowledge this is synthetic demo data')
    parser.add_argument('--database',default=None)
    args=parser.parse_args()
    if not args.allow_demo:
        raise SystemExit('Refusing to create demo accounts without --allow-demo')
    path=args.database or os.getenv('APP_DB_PATH','./data/verimark-demo.sqlite3')
    print('Demo database initialized.' if seed(path) else 'Existing accounts detected; demo seeding skipped.')
    print('DEMO ONLY login: admin@verimark.edu / DemoPass!2026')
