"""VeriMark API: authentication, academic records, simulated verification, reporting.

IMPORTANT: The biometric demonstration is NOT physical fingerprint verification.
No biometric template or raw fingerprint is collected or stored by this software.
"""
import csv
import hashlib
import io
import os
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from .db import add_log, database, init_db, now_iso
from .schemas import ChangePassword, ExamInput, Login, StudentInput, UserAccessUpdate, UserInput, VerificationInput

ph = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)
BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"


def to_public_user(row):
    return {k: row[k] for k in ('id','full_name','email','role','active')} if row else None


def fetchall(con, sql, values=()):
    return [dict(r) for r in con.execute(sql, values).fetchall()]


def fetchone(con, sql, values=()):
    row = con.execute(sql, values).fetchone()
    return dict(row) if row else None


def safe_csv(value):
    """Prevent spreadsheet formula injection on exported student-supplied values."""
    s = str(value if value is not None else '')
    if s.lstrip().startswith(('=', '+', '-', '@')):
        return "'" + s
    return s


def create_app(db_path=None):
    db_file = str(db_path or os.getenv('APP_DB_PATH', str(BASE_DIR.parent / 'data' / 'verimark.sqlite3')))
    init_db(db_file)
    app = FastAPI(title="VeriMark API", docs_url=None, redoc_url=None, openapi_url=None)
    app.mount('/static', StaticFiles(directory=STATIC_DIR), name='static')
    demo_mode = os.getenv('APP_DEMO_MODE', '0') == '1'
    secure_cookie = os.getenv('COOKIE_SECURE', '0') == '1'

    @app.middleware('http')
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
        response.headers['Content-Security-Policy'] = "default-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
        response.headers['Cache-Control'] = 'no-store' if request.url.path.startswith('/api') else 'private, max-age=300'
        return response

    def identify(request: Request):
        raw = request.cookies.get('sid')
        if not raw:
            raise HTTPException(401, 'Please sign in to continue')
        token_hash = hashlib.sha256(raw.encode()).hexdigest()
        with database(db_file) as con:
            row = con.execute('''SELECT u.*, s.csrf_token, s.expires_at, s.token_hash
                FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?''', (token_hash,)).fetchone()
            if not row or not row['active'] or row['expires_at'] < int(time.time()):
                raise HTTPException(401, 'Your session has expired. Please sign in again')
            return dict(row)

    def permitted(*roles, write=False):
        def checker(request: Request):
            user = identify(request)
            if roles and user['role'] not in roles:
                raise HTTPException(403, 'You do not have permission to perform this operation')
            if write and not secrets.compare_digest(request.headers.get('x-csrf-token',''),user['csrf_token']):
                raise HTTPException(403, 'Invalid security token')
            return user
        return checker

    def ip_of(request):
        # Never trust X-Forwarded-For without an explicitly trusted reverse proxy.
        return request.client.host if request.client else None

    @app.get('/')
    def index():
        return FileResponse(STATIC_DIR/'index.html')

    @app.get('/api/public/config')
    def public_config():
        return {'simulation_enabled': demo_mode, 'product': 'VeriMark', 'version':'1.0'}

    @app.post('/api/auth/login')
    def login(body: Login, request: Request, response: Response):
        email = body.email.strip().lower()
        client_ip = ip_of(request)
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=15)).isoformat(timespec='seconds')
        with database(db_file) as con:
            failures = con.execute('''SELECT COUNT(*) FROM security_logs
               WHERE event='login' AND result='denied' AND created_at >= ?
               AND (user_email=? OR ip_address=?)''', (cutoff, email, client_ip)).fetchone()[0]
            if failures >= 7:
                raise HTTPException(429, 'Too many login attempts. Try again in 15 minutes')
            user = con.execute('SELECT * FROM users WHERE email=?', (email,)).fetchone()
            valid = False
            if user and user['active']:
                try:
                    valid = ph.verify(user['password_hash'], body.password)
                except (VerifyMismatchError, VerificationError):
                    valid = False
            if not valid:
                add_log(con,'login','denied',email=email,details='Invalid credentials',ip=client_ip)
                raise_after = True
            else:
                raise_after = False
                token = secrets.token_urlsafe(40)
                csrf = secrets.token_urlsafe(32)
                expiry = int(time.time()) + 12 * 3600
                con.execute('INSERT INTO sessions VALUES (?,?,?,?,?)',
                            (hashlib.sha256(token.encode()).hexdigest(),user['id'],csrf,expiry,now_iso()))
                add_log(con,'login','success',user['id'],email,ip=client_ip)
        if raise_after:
            raise HTTPException(401,'Incorrect email or password')
        response.set_cookie('sid',token,httponly=True,secure=secure_cookie,samesite='strict',max_age=12*3600,path='/')
        return {'user':to_public_user(user), 'csrf_token':csrf}

    @app.post('/api/auth/logout')
    def logout(request: Request, response: Response, user=Depends(permitted(write=True))):
        with database(db_file) as con:
            con.execute('DELETE FROM sessions WHERE token_hash=?',(user['token_hash'],))
            add_log(con,'logout',actor_id=user['id'],email=user['email'],ip=ip_of(request))
        response.delete_cookie('sid',path='/',secure=secure_cookie,samesite='strict')
        return {'ok':True}

    @app.get('/api/me')
    def me(user=Depends(permitted())):
        return {'user':to_public_user(user),'csrf_token':user['csrf_token']}

    @app.get('/api/overview')
    def overview(user=Depends(permitted())):
        with database(db_file) as con:
            student_count = con.execute('SELECT COUNT(*) FROM students WHERE status="active"').fetchone()[0]
            enrolled = con.execute('SELECT COUNT(*) FROM students WHERE demo_enrolled=1 AND status="active"').fetchone()[0]
            exams_count = con.execute('SELECT COUNT(*) FROM exams WHERE status="active"').fetchone()[0]
            attendance_count = con.execute('SELECT COUNT(*) FROM attendance').fetchone()[0]
            recent = fetchall(con,'''SELECT a.id,a.verified_at,a.verification_mode,
                s.first_name||' '||s.last_name AS student_name,s.matric,e.code AS exam_code,
                e.title AS exam_title FROM attendance a JOIN students s ON a.student_id=s.id
                JOIN exams e ON a.exam_id=e.id ORDER BY a.verified_at DESC,a.id DESC LIMIT 7''')
            exams = fetchall(con,'''SELECT e.*, (SELECT COUNT(*) FROM attendance a WHERE a.exam_id=e.id) AS present_count,
                (SELECT COUNT(*) FROM students s WHERE s.status='active' AND
                (e.department='All Departments' OR s.department=e.department) AND
                (e.level='All' OR s.level=e.level)) AS eligible_count
                FROM exams e ORDER BY CASE e.status WHEN 'active' THEN 0 WHEN 'scheduled' THEN 1 ELSE 2 END,e.exam_date DESC LIMIT 8''')
            trend = fetchall(con,'''SELECT substr(verified_at,1,10) AS day,COUNT(*) AS total FROM attendance
                WHERE verified_at >= ? GROUP BY substr(verified_at,1,10) ORDER BY day''',
                ((datetime.now(timezone.utc)-timedelta(days=6)).date().isoformat(),))
            departments = fetchall(con,'''SELECT department,COUNT(*) AS total FROM students
                WHERE status='active' GROUP BY department ORDER BY total DESC''')
            attempts = con.execute("SELECT COUNT(*) FROM security_logs WHERE event='verification_demo' AND result='denied'").fetchone()[0]
            return dict(students=student_count, enrolled=enrolled,active_exams=exams_count,
                attendance=attendance_count,recent=recent,exams=exams,trend=trend,departments=departments,
                rejected_attempts=attempts, simulation_enabled=demo_mode)

    @app.get('/api/students')
    def students(search: str='', department: str='', user=Depends(permitted())):
        if len(search)>100 or len(department)>100:
            raise HTTPException(422,'Invalid search')
        with database(db_file) as con:
            return fetchall(con,'''SELECT * FROM students WHERE
                (?='' OR (matric||' '||first_name||' '||last_name||' '||department) LIKE ?)
                AND (?='' OR department=?) ORDER BY id DESC LIMIT 2000''',
                (search,'%'+search+'%',department,department))

    @app.post('/api/students',status_code=201)
    def create_student(body: StudentInput,request: Request,user=Depends(permitted('admin',write=True))):
        with database(db_file) as con:
            try:
                cur=con.execute('''INSERT INTO students
                    (matric,first_name,last_name,email,department,level,status,created_at)
                    VALUES(?,?,?,?,?,?,?,?)''',
                    (body.matric,body.first_name,body.last_name,body.email,body.department,body.level,body.status,now_iso()))
            except sqlite3.IntegrityError:
                raise HTTPException(409,'This matric number is already registered')
            add_log(con,'student_created',actor_id=user['id'],email=user['email'],details=body.matric,ip=ip_of(request))
            return fetchone(con,'SELECT * FROM students WHERE id=?',(cur.lastrowid,))

    @app.put('/api/students/{student_id}')
    def update_student(student_id: int,body: StudentInput,request: Request,user=Depends(permitted('admin',write=True))):
        with database(db_file) as con:
            if not fetchone(con,'SELECT id FROM students WHERE id=?',(student_id,)):
                raise HTTPException(404,'Student not found')
            try:
                con.execute('''UPDATE students SET matric=?,first_name=?,last_name=?,email=?,department=?,
                    level=?,status=? WHERE id=?''',
                    (body.matric,body.first_name,body.last_name,body.email,body.department,body.level,body.status,student_id))
            except sqlite3.IntegrityError:
                raise HTTPException(409,'This matric number is already registered')
            add_log(con,'student_updated',actor_id=user['id'],email=user['email'],details=body.matric,ip=ip_of(request))
            return fetchone(con,'SELECT * FROM students WHERE id=?',(student_id,))

    @app.post('/api/students/{student_id}/enroll-demo')
    def enroll_demo(student_id: int,request: Request,user=Depends(permitted('admin',write=True))):
        if not demo_mode:
            raise HTTPException(403,'Biometric simulation is disabled')
        with database(db_file) as con:
            student = fetchone(con,'SELECT * FROM students WHERE id=?',(student_id,))
            if not student:
                raise HTTPException(404,'Student not found')
            if student['status']!='active':
                raise HTTPException(409,'Inactive student cannot be enrolled')
            con.execute('UPDATE students SET demo_enrolled=1 WHERE id=?',(student_id,))
            add_log(con,'demo_enrollment',actor_id=user['id'],email=user['email'],details=f"Simulated enrollment for {student['matric']}",ip=ip_of(request))
            return {'ok':True,'simulation':True,'message':'Demo enrolment enabled. No biometric captured.'}

    @app.get('/api/exams')
    def exams(user=Depends(permitted())):
        with database(db_file) as con:
            return fetchall(con,'''SELECT e.*,
               (SELECT COUNT(*) FROM attendance a WHERE a.exam_id=e.id) AS present_count,
               (SELECT COUNT(*) FROM students s WHERE s.status='active' AND
                (e.department='All Departments' OR s.department=e.department) AND
                (e.level='All' OR s.level=e.level)) AS eligible_count
               FROM exams e ORDER BY CASE status WHEN 'active' THEN 0 WHEN 'scheduled' THEN 1 ELSE 2 END,exam_date DESC,id DESC''')

    @app.post('/api/exams',status_code=201)
    def create_exam(body: ExamInput,request: Request,user=Depends(permitted('admin',write=True))):
        with database(db_file) as con:
            try:
                cur=con.execute('''INSERT INTO exams
                   (code,title,department,level,exam_date,start_time,duration,venue,status,created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?)''',
                   (body.code.upper(),body.title,body.department,body.level,body.exam_date,
                   body.start_time,body.duration,body.venue,body.status,now_iso()))
            except sqlite3.IntegrityError:
                raise HTTPException(409,'An examination with this code already exists')
            add_log(con,'exam_created',actor_id=user['id'],email=user['email'],details=body.code,ip=ip_of(request))
            return fetchone(con,'SELECT * FROM exams WHERE id=?',(cur.lastrowid,))

    @app.put('/api/exams/{exam_id}')
    def update_exam(exam_id:int,body:ExamInput,request:Request,user=Depends(permitted('admin',write=True))):
        with database(db_file) as con:
            if not fetchone(con,'SELECT id FROM exams WHERE id=?',(exam_id,)):
                raise HTTPException(404,'Examination not found')
            try:
                con.execute('''UPDATE exams SET code=?,title=?,department=?,level=?,exam_date=?,
                    start_time=?,duration=?,venue=?,status=? WHERE id=?''',
                    (body.code.upper(),body.title,body.department,body.level,body.exam_date,
                    body.start_time,body.duration,body.venue,body.status,exam_id))
            except sqlite3.IntegrityError:
                raise HTTPException(409,'An examination with this code already exists')
            add_log(con,'exam_updated',actor_id=user['id'],email=user['email'],details=f'{body.code}: {body.status}',ip=ip_of(request))
            return fetchone(con,'SELECT * FROM exams WHERE id=?',(exam_id,))

    @app.post('/api/attendance/verify-demo')
    def verify_demo(body:VerificationInput,request:Request,user=Depends(permitted('admin','invigilator',write=True))):
        if not demo_mode:
            raise HTTPException(403,'Demo verification disabled. No fingerprint scanner is configured.')
        with database(db_file) as con:
            student = fetchone(con,'SELECT * FROM students WHERE id=?',(body.student_id,))
            exam = fetchone(con,'SELECT * FROM exams WHERE id=?',(body.exam_id,))
            if not student or not exam:
                raise HTTPException(404,'Student or examination not found')
            if exam['status']!='active':
                raise HTTPException(409,'Attendance can only be taken for an active examination')
            if student['status']!='active':
                raise HTTPException(409,'Student is inactive')
            if (exam['department']!='All Departments' and exam['department']!=student['department']) or (exam['level']!='All' and exam['level']!=student['level']):
                add_log(con,'verification_demo','denied',user['id'],user['email'],f"Ineligible: {student['matric']} / {exam['code']}",ip_of(request))
                raise_after = ('ineligible', 403, 'Student is not eligible for this examination')
            elif not student['demo_enrolled']:
                add_log(con,'verification_demo','denied',user['id'],user['email'],f"Not enrolled: {student['matric']}",ip_of(request))
                raise_after = ('not_enrolled',409,'Student has not been enrolled in demo mode')
            elif body.outcome=='no_match':
                add_log(con,'verification_demo','denied',user['id'],user['email'],f"Simulated non-match: {student['matric']} / {exam['code']}",ip_of(request))
                return {'verified':False,'simulation':True,'message':'Simulated fingerprint mismatch. Attendance not recorded.'}
            else:
                try:
                    cur=con.execute('''INSERT INTO attendance(student_id,exam_id,recorded_by,verified_at,verification_mode)
                      VALUES(?,?,?,?,?)''',(student['id'],exam['id'],user['id'],now_iso(),'simulation'))
                except sqlite3.IntegrityError:
                    add_log(con,'verification_demo','denied',user['id'],user['email'],f"Duplicate: {student['matric']} / {exam['code']}",ip_of(request))
                    raise_after=('duplicate',409,'Attendance has already been recorded for this student and examination')
                else:
                    add_log(con,'verification_demo','success',user['id'],user['email'],f"Simulated match: {student['matric']} / {exam['code']}",ip_of(request))
                    return {'verified':True,'simulation':True,'attendance_id':cur.lastrowid,
                        'recorded_at':now_iso(),'message':'Simulated match accepted. Demo attendance recorded.'}
        raise HTTPException(raise_after[1],raise_after[2])

    @app.get('/api/attendance')
    def attendance(exam_id:Optional[int]=None,search:str='',user=Depends(permitted())):
        if len(search)>100:
            raise HTTPException(422,'Invalid search')
        with database(db_file) as con:
            return fetchall(con,'''SELECT a.id,a.verified_at,a.verification_mode,a.exam_id,a.student_id,
                s.matric,s.first_name||' '||s.last_name AS student_name,s.department,s.level,
                e.code AS exam_code,e.title AS exam_title,u.full_name AS recorded_by_name
                FROM attendance a JOIN students s ON a.student_id=s.id
                JOIN exams e ON a.exam_id=e.id LEFT JOIN users u ON a.recorded_by=u.id
                WHERE (? IS NULL OR a.exam_id=?)
                AND (?='' OR (s.matric||' '||s.first_name||' '||s.last_name||' '||e.code) LIKE ?)
                ORDER BY a.verified_at DESC,a.id DESC LIMIT 3000''',
                (exam_id,exam_id,search,'%'+search+'%'))

    @app.get('/api/reports/summary')
    def reports(user=Depends(permitted())):
        with database(db_file) as con:
            by_exam=fetchall(con,'''SELECT e.id,e.code,e.title,e.exam_date,e.status,e.department,e.level,
             COUNT(a.id) AS present_count,
             (SELECT COUNT(*) FROM students s WHERE s.status='active' AND
               (e.department='All Departments' OR s.department=e.department) AND
               (e.level='All' OR s.level=e.level)) AS eligible_count
             FROM exams e LEFT JOIN attendance a ON a.exam_id=e.id
             GROUP BY e.id ORDER BY e.exam_date DESC,e.id DESC''')
            by_department=fetchall(con,'''SELECT s.department,COUNT(a.id) AS attended,
              COUNT(DISTINCT s.id) AS students_present FROM attendance a JOIN students s ON a.student_id=s.id
              GROUP BY s.department ORDER BY attended DESC''')
            total=con.execute('SELECT COUNT(*) FROM attendance').fetchone()[0]
            return {'by_exam':by_exam,'by_department':by_department,'total_attendance':total,'simulation':True}

    @app.get('/api/reports/roster')
    def exam_roster(exam_id:int, user=Depends(permitted())):
        with database(db_file) as con:
            exam = fetchone(con,'SELECT * FROM exams WHERE id=?',(exam_id,))
            if not exam:
                raise HTTPException(404,'Examination not found')
            rows = fetchall(con,'''SELECT s.id AS student_id,s.matric,
                 s.first_name||' '||s.last_name AS student_name,s.department,s.level,
                 CASE WHEN a.id IS NOT NULL THEN 'present' WHEN ?='completed' THEN 'absent' ELSE 'pending' END AS attendance_status,
                 a.verified_at,a.verification_mode
                 FROM students s LEFT JOIN attendance a ON a.student_id=s.id AND a.exam_id=?
                 WHERE s.status='active' AND (?='All Departments' OR s.department=?)
                 AND (?='All' OR s.level=?) ORDER BY s.matric''',
                 (exam['status'],exam_id,exam['department'],exam['department'],exam['level'],exam['level']))
            return {'exam':exam,'students':rows,'present':sum(r['attendance_status']=='present' for r in rows),
                    'absent':sum(r['attendance_status']=='absent' for r in rows),
                    'pending':sum(r['attendance_status']=='pending' for r in rows),
                    'note':'Present means a SIMULATED check-in. Pending has not checked in during an open exam; absent applies only after exam completion.'}

    @app.get('/api/reports/csv')
    def download_csv(exam_id:Optional[int]=None,user=Depends(permitted())):
        output=io.StringIO()
        writer=csv.writer(output)
        with database(db_file) as con:
            if exam_id is not None:
                exam = fetchone(con,'SELECT * FROM exams WHERE id=?',(exam_id,))
                if not exam:
                    raise HTTPException(404,'Examination not found')
                rows=fetchall(con,'''SELECT s.matric,
                     s.first_name||' '||s.last_name AS student,s.department,s.level,
                     CASE WHEN a.id IS NOT NULL THEN 'present' WHEN ?='completed' THEN 'absent' ELSE 'pending' END AS attendance_status,
                     a.verified_at,a.verification_mode
                     FROM students s LEFT JOIN attendance a ON a.student_id=s.id AND a.exam_id=?
                     WHERE s.status='active' AND (?='All Departments' OR s.department=?)
                     AND (?='All' OR s.level=?) ORDER BY s.matric''',
                     (exam['status'],exam_id,exam['department'],exam['department'],exam['level'],exam['level']))
                writer.writerow(['Examination Code','Examination','Matric Number','Student Name',
                    'Department','Level','Attendance Status','Recorded At (UTC)','Verification Mode'])
                for r in rows:
                    writer.writerow([safe_csv(x) for x in (exam['code'],exam['title'],r['matric'],
                      r['student'],r['department'],r['level'],r['attendance_status'],
                      r['verified_at'],r['verification_mode'])])
            else:
                rows=fetchall(con,'''SELECT e.code,e.title,s.matric,s.first_name||' '||s.last_name AS student,
                    s.department,s.level,a.verified_at,a.verification_mode
                    FROM attendance a JOIN students s ON s.id=a.student_id JOIN exams e ON e.id=a.exam_id
                    ORDER BY e.code,s.matric''')
                writer.writerow(['Examination Code','Examination','Matric Number','Student Name',
                    'Department','Level','Recorded At (UTC)','Verification Mode'])
                for r in rows:
                    writer.writerow([safe_csv(r[k]) for k in ('code','title','matric','student',
                          'department','level','verified_at','verification_mode')])
        filename=f'verimark-attendance-{exam_id if exam_id else "all"}.csv'
        return Response(content='\ufeff'+output.getvalue(),media_type='text/csv; charset=utf-8',
                        headers={'Content-Disposition':f'attachment; filename="{filename}"'})

    @app.get('/api/users')
    def users(user=Depends(permitted('admin'))):
        with database(db_file) as con:
            return fetchall(con,'SELECT id,full_name,email,role,active,created_at FROM users ORDER BY id')

    @app.post('/api/users',status_code=201)
    def create_user(body:UserInput,request:Request,user=Depends(permitted('admin',write=True))):
        with database(db_file) as con:
            try:
                cur=con.execute('INSERT INTO users(full_name,email,password_hash,role,created_at) VALUES(?,?,?,?,?)',
                    (body.full_name.strip(),body.email,ph.hash(body.password),body.role,now_iso()))
            except sqlite3.IntegrityError:
                raise HTTPException(409,'This email is already registered')
            add_log(con,'user_created',actor_id=user['id'],email=user['email'],details=body.email,ip=ip_of(request))
            return fetchone(con,'SELECT id,full_name,email,role,active,created_at FROM users WHERE id=?',(cur.lastrowid,))

    @app.patch('/api/users/{staff_id}/access')
    def update_user_access(staff_id:int,body:UserAccessUpdate,request:Request,
                           user=Depends(permitted('admin',write=True))):
        if staff_id==user['id']:
            raise HTTPException(403,'You cannot change your own access level')
        with database(db_file) as con:
            target=fetchone(con,'SELECT id,email,role FROM users WHERE id=?',(staff_id,))
            if not target:
                raise HTTPException(404,'Staff member not found')
            # A remaining active administrator is guaranteed by prohibiting self edits.
            con.execute('UPDATE users SET role=?,active=? WHERE id=?',
                        (body.role,int(body.active),staff_id))
            con.execute('DELETE FROM sessions WHERE user_id=?',(staff_id,))
            add_log(con,'staff_access_updated',actor_id=user['id'],email=user['email'],
                    details=f"{target['email']}: {body.role}, active={body.active}",ip=ip_of(request))
            return fetchone(con,'SELECT id,full_name,email,role,active,created_at FROM users WHERE id=?',(staff_id,))

    @app.post('/api/profile/password')
    def change_password(body:ChangePassword,request:Request,user=Depends(permitted(write=True))):
        try:
            correct=ph.verify(user['password_hash'],body.current_password)
        except (VerifyMismatchError,VerificationError):
            correct=False
        if not correct:
            raise HTTPException(400,'Current password is incorrect')
        if body.current_password==body.new_password:
            raise HTTPException(400,'Choose a different password')
        with database(db_file) as con:
            con.execute('UPDATE users SET password_hash=? WHERE id=?',(ph.hash(body.new_password),user['id']))
            con.execute('DELETE FROM sessions WHERE user_id=? AND token_hash!=?',(user['id'],user['token_hash']))
            add_log(con,'password_changed',actor_id=user['id'],email=user['email'],ip=ip_of(request))
        return {'ok':True}

    @app.get('/api/security/logs')
    def logs(user=Depends(permitted('admin'))):
        with database(db_file) as con:
            return fetchall(con,'''SELECT l.*,u.full_name AS actor_name FROM security_logs l
                LEFT JOIN users u ON l.actor_id=u.id ORDER BY l.id DESC LIMIT 150''')

    return app


app = create_app()
