from fastapi.testclient import TestClient

from app import app, init_db


def login(client: TestClient, user_id: str) -> str:
    response = client.post('/auth/demo-login', json={'user_id': user_id})
    assert response.status_code == 200
    return response.json()['access_token']


def auth(token: str) -> dict:
    return {'Authorization': f'Bearer {token}'}


def test_qr_ble_attendance_is_one_time(tmp_path, monkeypatch):
    monkeypatch.setattr('app.DB_PATH', tmp_path / 'test.db')
    init_db()
    with TestClient(app) as client:
        faculty = login(client, 'faculty-1')
        student = login(client, 'student-1')
        session = client.post('/sessions/start', headers=auth(faculty), json={'subject': 'Testing'}).json()
        qr = client.get(f"/sessions/{session['session_id']}/qr", headers=auth(faculty)).json()
        payload = {'qr_token': qr['qr_token'], 'ble_id': session['ble_id'], 'ble_challenge': 'a' * 32}
        first = client.post('/attendance/verify', headers=auth(student), json=payload)
        second = client.post('/attendance/verify', headers=auth(student), json=payload)
        assert first.status_code == 200
        assert second.status_code == 409


def test_fallback_code_requires_faculty_confirmation(tmp_path, monkeypatch):
    monkeypatch.setattr('app.DB_PATH', tmp_path / 'test.db')
    init_db()
    with TestClient(app) as client:
        faculty = login(client, 'faculty-1')
        student = login(client, 'student-1')
        client.post('/sessions/start', headers=auth(faculty), json={'subject': 'Testing'})
        created = client.post('/faculty-codes', headers=auth(faculty), json={'student_id': 'student-1'})
        assert created.status_code == 200
        code = created.json()
        verified = client.post(f"/faculty-codes/{code['code_id']}/verify", headers=auth(student), json={'code': code['code']})
        assert verified.status_code == 200
        assert verified.json()['status'] == 'PENDING_INSPECTION'
        confirmed = client.post(f"/faculty-codes/{code['code_id']}/confirm", headers=auth(faculty))
        assert confirmed.status_code == 200


def test_student_cannot_start_session(tmp_path, monkeypatch):
    monkeypatch.setattr('app.DB_PATH', tmp_path / 'test.db')
    init_db()
    with TestClient(app) as client:
        student = login(client, 'student-1')
        response = client.post('/sessions/start', headers=auth(student), json={'subject': 'Nope'})
        assert response.status_code == 403

