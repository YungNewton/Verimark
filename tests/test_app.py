import os
import csv
import io
import pytest
from fastapi.testclient import TestClient
from app.main import create_app
from app.seed_demo import seed


@pytest.fixture
def client(tmp_path,monkeypatch):
    monkeypatch.setenv('APP_DEMO_MODE','1')
    path=tmp_path/'test.sqlite3'
    seed(str(path))
    with TestClient(create_app(str(path))) as c:
        yield c


def login(client,email='admin@verimark.edu',password='DemoPass!2026'):
    r=client.post('/api/auth/login',json={'email':email,'password':password})
    assert r.status_code==200,r.text
    return {'x-csrf-token':r.json()['csrf_token']}


def payload(matric='UNI/CSC/24/999'):
    return {'matric':matric,'first_name':'Demo','last_name':'Candidate',
        'email':'demo@example.edu','department':'Computer Science','level':'300','status':'active'}


def exam_payload(code='CSC 450',status='active'):
    return {'code':code,'title':'Information Security','department':'Computer Science','level':'300',
            'exam_date':'2026-11-15','start_time':'10:00','duration':120,'venue':'Hall A','status':status}


def test_login_required(client):
    assert client.get('/api/students').status_code==401
    assert client.get('/api/security/logs').status_code==401
    assert client.post('/api/attendance/verify-demo',json={'student_id':1,'exam_id':1,'outcome':'match'}).status_code==401


def test_wrong_login_and_success(client):
    assert client.post('/api/auth/login',json={'email':'admin@verimark.edu','password':'bad'}).status_code==401
    csrf=login(client)
    assert client.get('/api/me').json()['user']['role']=='admin'
    assert len(client.get('/api/security/logs').json())>=2


def test_csrf_required(client):
    login(client)
    assert client.post('/api/students',json=payload()).status_code==403
    assert client.post('/api/auth/logout').status_code==403


def test_create_student_and_unique_matric(client):
    auth=login(client)
    r=client.post('/api/students',json=payload(),headers=auth)
    assert r.status_code==201,r.text
    assert r.json()['demo_enrolled']==0
    r2=client.post('/api/students',json=payload(),headers=auth)
    assert r2.status_code==409
    assert any(s['matric']=='UNI/CSC/24/999' for s in client.get('/api/students').json())


def test_student_validation(client):
    auth=login(client)
    invalid=payload();invalid['matric']='bad<sql>'
    assert client.post('/api/students',json=invalid,headers=auth).status_code==422
    invalid=payload();invalid['first_name']=''
    assert client.post('/api/students',json=invalid,headers=auth).status_code==422


def test_enrol_demo_match_and_duplicate(client):
    auth=login(client)
    s=client.post('/api/students',json=payload(),headers=auth).json()
    e=client.post('/api/exams',json=exam_payload(),headers=auth).json()
    r=client.post('/api/attendance/verify-demo',json={'student_id':s['id'],'exam_id':e['id'],'outcome':'match'},headers=auth)
    assert r.status_code==409 # no demo enrolment yet
    assert client.post(f"/api/students/{s['id']}/enroll-demo",headers=auth).status_code==200
    match=client.post('/api/attendance/verify-demo',json={'student_id':s['id'],'exam_id':e['id'],'outcome':'match'},headers=auth)
    assert match.status_code==200,match.text
    assert match.json()['verified'] is True
    assert match.json()['simulation'] is True
    dup=client.post('/api/attendance/verify-demo',json={'student_id':s['id'],'exam_id':e['id'],'outcome':'match'},headers=auth)
    assert dup.status_code==409
    filtered=client.get(f"/api/attendance?exam_id={e['id']}").json()
    assert len(filtered)==1
    assert filtered[0]['verification_mode']=='simulation'


def test_nonmatching_fingerprint_demo_never_records(client):
    auth=login(client)
    e=client.post('/api/exams',json=exam_payload(),headers=auth).json()
    original=len(client.get(f"/api/attendance?exam_id={e['id']}").json())
    result=client.post('/api/attendance/verify-demo',json={'student_id':1,'exam_id':e['id'],'outcome':'no_match'},headers=auth)
    assert result.status_code==200
    assert result.json()['verified'] is False
    assert len(client.get(f"/api/attendance?exam_id={e['id']}").json())==original


def test_ineligible_student_and_closed_exam(client):
    auth=login(client)
    e=client.post('/api/exams',json=exam_payload(),headers=auth).json()
    # student id 23 is Economics 200, exam CSC 300
    assert client.post('/api/attendance/verify-demo',json={'student_id':23,'exam_id':e['id'],'outcome':'match'},headers=auth).status_code==403
    e2=client.post('/api/exams',json=exam_payload('CSC 451','scheduled'),headers=auth).json()
    assert client.post('/api/attendance/verify-demo',json={'student_id':1,'exam_id':e2['id'],'outcome':'match'},headers=auth).status_code==409


def test_invigilator_permissions(client):
    auth=login(client,'staff@verimark.edu','StaffPass!2026')
    assert client.get('/api/exams').status_code==200
    assert client.post('/api/exams',json=exam_payload(),headers=auth).status_code==403
    assert client.post('/api/students',json=payload(),headers=auth).status_code==403
    assert client.get('/api/users').status_code==403
    assert client.post('/api/attendance/verify-demo',json={'student_id':1,'exam_id':1,'outcome':'no_match'},headers=auth).status_code==200


def test_export_csv_and_reports(client):
    login(client)
    r=client.get('/api/reports/csv')
    assert r.status_code==200
    assert 'attachment' in r.headers['content-disposition']
    rows=list(csv.reader(io.StringIO(r.content.decode('utf-8-sig'))))
    assert len(rows)>1
    assert rows[0][-1]=='Verification Mode'
    report=client.get('/api/reports/summary').json()
    assert report['total_attendance']>=40
    assert len(report['by_exam'])==5


def test_logout_invalidates_session(client):
    auth=login(client)
    assert client.post('/api/auth/logout',headers=auth).status_code==200
    assert client.get('/api/me').status_code==401


def test_password_change(client):
    auth=login(client)
    r=client.post('/api/profile/password',headers=auth,json={
        'current_password':'DemoPass!2026','new_password':'ThisIsANewDemoPassword!22'})
    assert r.status_code==200,r.text
    assert client.post('/api/auth/login',json={'email':'admin@verimark.edu','password':'DemoPass!2026'}).status_code==401
    assert client.post('/api/auth/login',json={'email':'admin@verimark.edu','password':'ThisIsANewDemoPassword!22'}).status_code==200


def test_disabled_demo_mode(tmp_path,monkeypatch):
    path=tmp_path/'test.sqlite3'
    seed(str(path))
    monkeypatch.setenv('APP_DEMO_MODE','0')
    with TestClient(create_app(str(path))) as c:
        auth=login(c)
        assert c.post('/api/attendance/verify-demo',json={'student_id':1,'exam_id':1,'outcome':'match'},headers=auth).status_code==403
        assert c.post('/api/students/1/enroll-demo',headers=auth).status_code==403


def test_exam_roster_present_absent_and_csv(client):
    login(client)
    result=client.get('/api/reports/roster?exam_id=1')
    assert result.status_code==200,result.text
    data=result.json()
    assert data['present']==17
    assert data['absent']==0
    assert data['pending']==15
    assert len(data['students'])==32
    assert {r['attendance_status'] for r in data['students']}=={'present','pending'}
    r=client.get('/api/reports/csv?exam_id=1')
    rows=list(csv.reader(io.StringIO(r.content.decode('utf-8-sig'))))
    assert 'Attendance Status' in rows[0]
    assert len(rows)==33
    assert sum('pending' in row for row in rows[1:])==15
    complete=client.get('/api/reports/roster?exam_id=5').json()
    assert complete['present']==20 and complete['absent']==12 and complete['pending']==0
    assert client.get('/api/reports/roster?exam_id=9999').status_code==404


def test_change_staff_access_revokes_login(client):
    auth=login(client)
    staff=next(u for u in client.get('/api/users').json() if u['role']=='invigilator')
    r=client.patch(f"/api/users/{staff['id']}/access",headers=auth,json={'role':'invigilator','active':False})
    assert r.status_code==200,r.text
    assert r.json()['active']==0
    assert client.post('/api/auth/login',json={'email':'staff@verimark.edu','password':'StaffPass!2026'}).status_code==401
    own=client.patch('/api/users/1/access',headers=auth,json={'role':'invigilator','active':False})
    assert own.status_code==403
